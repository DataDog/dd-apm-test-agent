"""OTel exports must appear in Lapdog queries and self-hosted storage."""

import asyncio
import copy
import json
import time
from unittest.mock import Mock

from google.protobuf.json_format import ParseDict
from grpc import aio as grpc_aio
from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import ExportTraceServiceRequest
from opentelemetry.proto.collector.trace.v1.trace_service_pb2_grpc import TraceServiceStub
import pytest

from ddapm_test_agent.agent import make_otlp_grpc_server_async
from ddapm_test_agent.agent import make_otlp_http_app
from lapdog.self_host.app import STORE_KEY

from .test_lapdog_otel_mapping import CHAT
from .test_lapdog_otel_mapping import attrs
from .test_lapdog_otel_mapping import batch
from .test_lapdog_otel_mapping import span


@pytest.fixture
async def otlp(lapdog_agent, aiohttp_client):
    return await aiohttp_client(make_otlp_http_app(lapdog_agent.app["agent"]))


async def send(otlp, *spans, token=None):
    response = await otlp.post(
        "/v1/traces",
        json=batch(*spans),
        headers={"X-Datadog-Test-Session-Token": token} if token else {},
    )
    assert response.status == 200, await response.text()


async def query(client):
    response = await client.post(
        "/api/unstable/llm-obs-query-rewriter/list?type=llmobs",
        json={"list": {"limit": 100, "search": {"query": ""}}},
    )
    assert response.status == 200, await response.text()
    return [event["event"]["custom"] for event in (await response.json())["result"]["events"]]


async def drain(lapdog_agent):
    task = lapdog_agent.app["lapdog_forwarding"]._application_post
    if task is not None:
        await task


@pytest.mark.parametrize("transport", ["json", "protobuf", "grpc"])
@pytest.mark.parametrize("aliases", [False, True])
@pytest.mark.parametrize("explicit_total", [None, 0, 99])
async def test_otlp_appears_in_existing_queries(otlp, lapdog_agent, transport, available_port, aliases, explicit_total):
    usage = (
        {"gen_ai.usage.prompt_tokens": 7, "gen_ai.usage.completion_tokens": 3}
        if aliases
        else {"gen_ai.usage.input_tokens": 7, "gen_ai.usage.output_tokens": 3}
    )
    if explicit_total is not None:
        usage["gen_ai.usage.total_tokens"] = explicit_total
    payload = batch(span(attributes={**CHAT, **usage}))
    message = ParseDict(payload, ExportTraceServiceRequest())
    if transport == "grpc":
        port = int(available_port)
        grpc_server = await make_otlp_grpc_server_async(
            lapdog_agent.app["agent"], http_port=otlp.server.port, grpc_port=port
        )
        try:
            async with grpc_aio.insecure_channel("127.0.0.1:" + str(port)) as channel:
                await TraceServiceStub(channel).Export(message)
        finally:
            await grpc_server.stop(0)
    else:
        response = await otlp.post(
            "/v1/traces",
            **(
                {"json": payload}
                if transport == "json"
                else {"data": message.SerializeToString(), "headers": {"Content-Type": "application/x-protobuf"}}
            )
        )
        assert response.status == 200, await response.text()
    stored = await query(lapdog_agent)
    assert len(stored) == 1
    assert stored[0]["metrics"]["input_tokens"] == 7
    assert stored[0]["metrics"]["output_tokens"] == 3
    assert stored[0]["metrics"]["total_tokens"] == (10 if explicit_total is None else explicit_total)
    assert stored[0]["trace"]["total_tokens"] == (10 if explicit_total is None else explicit_total)
    assert stored[0]["service"] == "app"
    intake = lapdog_agent.app["lapdog_otlp_intake"]
    retained = intake.converter.estimated_bytes
    assert await query(lapdog_agent) == stored
    assert intake.converter.estimated_bytes == retained


async def test_late_parent_and_replacement_remove_old_fields(otlp, lapdog_agent):
    await send(otlp, span(2, parent=1, attributes={**CHAT, "gen_ai.input.messages": '[{"content":"old"}]'}))
    original = (await query(lapdog_agent))[0]
    await send(otlp, span(1, attributes={"gen_ai.operation.name": "invoke_agent"}), span(2, parent=1))
    stored = {item["span_id"]: item for item in await query(lapdog_agent)}
    assert len(stored) == 2
    assert stored["2"]["trace_id"] == original["trace_id"]
    assert stored["2"]["parent_id"] == "1"
    response = await lapdog_agent.get("/api/ui/llm-obs/v1/trace/" + original["trace_id"])
    assert response.status == 200
    trace = (await response.json())["data"]["attributes"]
    assert trace["root_id"] == "1"
    assert trace["spans"]["1"]["children_ids"] == ["2"]
    assert trace["spans"]["2"]["parent_id"] == "1"
    assert "old" not in str(stored["2"].get("meta", {}).get("input"))
    await send(otlp, span(1, parent=2))
    assert {item["span_id"]: item for item in await query(lapdog_agent)} == stored


async def test_session_restart_clear_and_isolation(otlp, lapdog_agent):
    api = lapdog_agent.app["llmobs_event_platform_api"]
    await send(otlp, span(1), token="one")
    await send(otlp, span(2, parent=1), token="two")
    assert api.get_llmobs_spans("two")[0]["parent_id"] == "undefined"
    response = await lapdog_agent.get("/test/session/start", headers={"X-Datadog-Test-Session-Token": "one"})
    assert response.status == 200
    await send(otlp, span(2, parent=1), token="one")
    assert len(api.get_llmobs_spans("one")) == 1
    assert api.get_llmobs_spans("one")[0]["parent_id"] == "undefined"
    response = await lapdog_agent.get("/test/session/clear")
    assert response.status == 200
    assert api.get_llmobs_spans() == []
    assert api._memory._converted_requests == {}
    await send(otlp, span(1), token="one")
    assert len(api.get_llmobs_spans("one")) == 1


async def test_converted_spans_follow_request_eviction(otlp, lapdog_agent):
    agent = lapdog_agent.app["agent"]
    memory = lapdog_agent.app["llmobs_event_platform_api"]._memory
    await send(otlp, span(1))
    assert len(memory._converted_requests) == 1
    agent.max_request_bytes = 1
    await send(otlp, span(1, trace="ffffffffffffffffffffffffffffffff"))
    assert len(agent._requests) == len(memory._converted_requests) == 1
    assert len(await query(lapdog_agent)) == 1


async def test_stored_link_targets_respect_sessions_and_eviction(otlp, lapdog_agent):
    converter = lapdog_agent.app["lapdog_otlp_intake"].converter
    memory = lapdog_agent.app["llmobs_event_platform_api"]
    target_trace = "ffffffffffffffff1122334455667788"
    sdk_trace_id = "11223344556677889900aabbccddeeff"
    await send(otlp, span(2, trace=target_trace, attributes={**CHAT, "llmobs_trace_id": sdk_trace_id}), token="target")
    link = {"trace_id": span(trace=target_trace)["trace_id"], "span_id": span(2)["span_id"]}
    converter.clear()
    await send(otlp, span(3, links=[link]), token="other")
    source = next(item for item in memory.get_llmobs_spans("other") if item["span_id"] == "3")
    assert source["span_links"] == [{"trace_id": target_trace, "span_id": "2"}]
    converter.clear()
    await send(
        otlp,
        span(
            4,
            links=[
                link,
                {**link, "span_id": span(9)["span_id"]},
                {**link, "trace_id": span(trace="88888888888888881122334455667788")["trace_id"]},
            ],
        ),
        token="target",
    )
    source = next(item for item in memory.get_llmobs_spans("target") if item["span_id"] == "4")
    assert source["span_links"] == [
        {"trace_id": sdk_trace_id, "span_id": "2"},
        {"trace_id": target_trace, "span_id": "9"},
        {"trace_id": "88888888888888881122334455667788", "span_id": "2"},
    ]
    converter.clear()
    lapdog_agent.app["agent"].max_request_bytes = 1
    await send(otlp, span(5, links=[link]), token="target")
    assert lapdog_agent.app["agent"].evicted_requests > 0
    source = next(item for item in memory.get_llmobs_spans("target") if item["span_id"] == "5")
    assert source["span_links"] == [{"trace_id": target_trace, "span_id": "2"}]


@pytest.mark.parametrize("token", [None, "retry-session"])
async def test_identical_export_after_request_eviction(otlp, lapdog_agent, self_hosted_server, token):
    forwarding = lapdog_agent.app["lapdog_forwarding"]
    forwarding.configure_self_hosted(str(self_hosted_server.make_url("")).rstrip("/"), False)
    source = span()
    source["start_time_unix_nano"] = str(time.time_ns())
    source["end_time_unix_nano"] = str(int(source["start_time_unix_nano"]) + 1000)
    await send(otlp, source, token=token)
    await drain(lapdog_agent)
    sent = forwarding.self_hosted_stats.to_json()["spans_last_hour"]
    agent = lapdog_agent.app["agent"]
    memory = lapdog_agent.app["llmobs_event_platform_api"]
    agent.max_request_bytes = 1
    await send(otlp, source, token=token)
    await drain(lapdog_agent)
    assert agent.evicted_requests > 0
    assert len(memory.get_llmobs_spans(token)) == 1
    assert len(await query(self_hosted_server)) == 1
    assert len(await query(lapdog_agent)) == 1
    assert forwarding.self_hosted_stats.to_json()["spans_last_hour"] == sent


@pytest.mark.parametrize("loss", ["expiry", "eviction"])
@pytest.mark.parametrize("bridge", [False, True])
@pytest.mark.parametrize("token", [None, "parent-session"])
async def test_local_parent_recovery_after_converter_state_loss(
    otlp, lapdog_agent, self_hosted_server, loss, bridge, token
):
    converter = lapdog_agent.app["lapdog_otlp_intake"].converter
    converter.max_traces = 1
    forwarding = lapdog_agent.app["lapdog_forwarding"]
    forwarding.configure_self_hosted(str(self_hosted_server.make_url("")).rstrip("/"), False)
    parent = span(1, attributes={"gen_ai.operation.name": "invoke_agent"})
    child = span(2, parent=5 if bridge else 1)
    sources = [parent, child]
    if bridge:
        sources.append(span(5, parent=1, attributes={"http.request.method": "POST"}))
    for source in sources:
        source["start_time_unix_nano"] = str(time.time_ns())
        source["end_time_unix_nano"] = str(int(source["start_time_unix_nano"]) + 1000)
    await send(otlp, *sources, token=token)
    await drain(lapdog_agent)
    memory = lapdog_agent.app["llmobs_event_platform_api"]
    assert next(s for s in memory.get_llmobs_spans(token) if s["span_id"] == "2")["parent_id"] == "1"
    if loss == "expiry":
        converter.clock = lambda: time.monotonic() + 1000
    else:
        await send(otlp, span(4, trace="ffffffffffffffffffffffffffffffff"), token=token)
    await send(otlp, child, token=token)
    await drain(lapdog_agent)
    assert next(s for s in memory.get_llmobs_spans(token) if s["span_id"] == "2")["parent_id"] == "1"
    assert next(s for s in await query(self_hosted_server) if s["span_id"] == "2")["parent_id"] == "1"
    if bridge:
        changed_bridge = span(5, parent=6, attributes={"http.request.method": "POST"})
        await send(otlp, changed_bridge, child, token=token)
    else:
        child["parent_span_id"] = ""
        await send(otlp, child, token=token)
    await drain(lapdog_agent)
    assert next(s for s in memory.get_llmobs_spans(token) if s["span_id"] == "2")["parent_id"] == "undefined"


async def test_cost_aliases_overrides_and_repricing(otlp, lapdog_agent, monkeypatch):
    price = Mock(return_value={"estimated_total_cost": 123})
    monkeypatch.setattr("lapdog.model_pricing.compute_cost_metrics", price)
    attributes = {**CHAT, "gen_ai.usage.prompt_tokens": 7, "gen_ai.usage.completion_tokens": 3}
    await send(otlp, span(attributes=attributes))
    assert (await query(lapdog_agent))[0]["metrics"]["estimated_total_cost"] == 123
    price.return_value = {"estimated_total_cost": 234}
    await send(otlp, span(attributes={**attributes, "gen_ai.usage.prompt_tokens": 8}))
    assert (await query(lapdog_agent))[0]["metrics"]["estimated_total_cost"] == 234
    await send(otlp, span(attributes={**attributes, "gen_ai.usage.cost": 0.000001}))
    assert (await query(lapdog_agent))[0]["metrics"]["estimated_total_cost"] == 1000


async def test_intake_distinguishes_sdk_ownership_from_submission(otlp, lapdog_agent, self_hosted_server):
    forwarding = lapdog_agent.app["lapdog_forwarding"]
    forwarding.configure_self_hosted(str(self_hosted_server.make_url("")).rstrip("/"), False)
    await send(
        otlp,
        span(attributes={"http.request.method": "GET"}),
        span(2, attributes={**CHAT, "_dd.llmobs.enabled": 1}),
        span(
            3,
            attributes={
                **CHAT,
                "_dd.llmobs.submitted": "1",
                "gen_ai.input.messages": '[{"role":123,"content":"hello"}]',
            },
        ),
        span(4, parent=9, attributes={"http.request.method": "GET", "_dd.llmobs.submitted": "1"}),
        span(5, parent=4),
    )
    await drain(lapdog_agent)
    for client in (lapdog_agent, self_hosted_server):
        stored = {item["span_id"]: item for item in await query(client)}
        assert set(stored) == {"3", "5"}
        assert stored["3"]["kind"] == "llm"
        assert stored["3"]["meta"]["input"]["messages"] == [{"role": "user", "content": "hello"}]
        assert stored["5"]["parent_id"] == "4"


async def test_error_details_reach_ui_queries(otlp, lapdog_agent):
    await send(otlp, span(status={"code": "STATUS_CODE_ERROR", "message": "provider rejected the request"}))
    converted = (await query(lapdog_agent))[0]
    assert converted["status"] == "error"
    assert converted["meta"]["error"]["message"] == "provider rejected the request"


async def test_forwarded_replacements_preserve_valid_data(otlp, lapdog_agent, self_hosted_server):
    forwarding = lapdog_agent.app["lapdog_forwarding"]
    forwarding.configure_self_hosted(str(self_hosted_server.make_url("")).rstrip("/"), False)
    source = span(2, parent=1, attributes={**CHAT, "gen_ai.input.messages": '[{"content":"old"}]'})
    source["start_time_unix_nano"] = str(time.time_ns())
    source["end_time_unix_nano"] = str(int(source["start_time_unix_nano"]) + 1000)
    await send(otlp, source)
    await drain(lapdog_agent)
    original = (await query(self_hosted_server))[0]
    parent = copy.deepcopy(source)
    parent.update(
        span_id=span(1)["span_id"], parent_span_id="", attributes=attrs({"gen_ai.operation.name": "invoke_agent"})
    )
    source["attributes"] = attrs(CHAT)
    await send(otlp, parent, source)
    await drain(lapdog_agent)
    remote = {item["span_id"]: item for item in await query(self_hosted_server)}
    assert len(remote) == 2
    assert remote["2"]["trace_id"] == original["trace_id"]
    assert remote["2"]["parent_id"] == "1"
    assert "old" not in str(remote["2"]["meta"].get("input"))
    local = {item["span_id"]: item for item in await query(lapdog_agent)}
    parent["parent_span_id"] = source["span_id"]
    await send(otlp, parent)
    await drain(lapdog_agent)
    assert {item["span_id"]: item for item in await query(self_hosted_server)} == remote
    assert {item["span_id"]: item for item in await query(lapdog_agent)} == local


async def test_forwarded_replacements_wait_for_earlier_exports(otlp, lapdog_agent, self_hosted_server, monkeypatch):
    store = self_hosted_server.app[STORE_KEY]
    started, release = asyncio.Event(), asyncio.Event()
    insert = store.insert_spans

    async def delay_first(spans):
        if not started.is_set():
            started.set()
            await release.wait()
        return await insert(spans)

    monkeypatch.setattr(store, "insert_spans", delay_first)
    forwarding = lapdog_agent.app["lapdog_forwarding"]
    forwarding.configure_self_hosted(str(self_hosted_server.make_url("")).rstrip("/"), False)
    source = span(attributes={**CHAT, "gen_ai.input.messages": '[{"content":"old"}]'})
    source["start_time_unix_nano"] = str(time.time_ns())
    source["end_time_unix_nano"] = str(int(source["start_time_unix_nano"]) + 1000)
    await send(otlp, source)
    await asyncio.wait_for(started.wait(), timeout=5)
    source["attributes"] = attrs({**CHAT, "gen_ai.input.messages": '[{"content":"new"}]'})
    try:
        await send(otlp, source)
    finally:
        release.set()
    await drain(lapdog_agent)
    remote = await query(self_hosted_server)
    assert len(remote) == 1
    assert remote[0]["meta"]["input"]["messages"] == [{"role": "user", "content": "new"}]


@pytest.mark.parametrize("encoding", ["json", "protobuf"])
async def test_valid_json_content_survives_http_intake(otlp, lapdog_agent, encoding):
    literal = "show }{ and ][ literally"
    messages = [
        {"role": "user", "content": literal},
        {
            "role": "assistant",
            "parts": [
                {"type": "tool_call", "name": "echo", "id": "call-1", "arguments": json.dumps({"pattern": literal})},
            ],
        },
    ]
    payload = batch(
        span(
            attributes={
                **CHAT,
                "openinference.span.kind": "LLM",
                "gen_ai.input.messages": json.dumps(messages),
                "llm.invocation_parameters": json.dumps({"pattern": literal}),
            }
        )
    )
    if encoding == "json":
        response = await otlp.post("/v1/traces", json=payload)
    else:
        message = ParseDict(payload, ExportTraceServiceRequest())
        response = await otlp.post(
            "/v1/traces", data=message.SerializeToString(), headers={"Content-Type": "application/x-protobuf"}
        )
    assert response.status == 200
    stored = await query(lapdog_agent)
    assert len(stored) == 1
    meta = stored[0]["meta"]
    observed = {
        "message": meta["input"]["messages"][0]["content"],
        "tool_arguments": meta["input"]["messages"][1]["tool_calls"][0]["arguments"],
        "metadata": meta["metadata"]["pattern"],
    }
    assert observed == {"message": literal, "tool_arguments": {"pattern": literal}, "metadata": literal}


@pytest.mark.parametrize("clear_port", ["main", "otlp"])
@pytest.mark.parametrize("token", [None, "review-session"])
async def test_reexport_after_http_session_clear(otlp, lapdog_agent, clear_port, token):
    headers = {"X-Datadog-Test-Session-Token": token} if token else {}
    payload = batch(span())
    response = await otlp.post("/v1/traces", json=payload, headers=headers)
    assert response.status == 200
    assert len(await query(lapdog_agent)) == 1
    receiver = lapdog_agent if clear_port == "main" else otlp
    response = await receiver.get("/test/session/clear", headers=headers)
    assert response.status == 200
    assert await query(lapdog_agent) == []
    # Repeat the exact export, including timestamps.
    response = await otlp.post("/v1/traces", json=payload, headers=headers)
    assert response.status == 200
    stored = await query(lapdog_agent)
    assert len(stored) == 1
