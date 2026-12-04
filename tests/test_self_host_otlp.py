"""Direct OTLP intake must preserve local query behavior and safe database retries."""

import asyncio
import copy
import gzip
import json
import time
from unittest.mock import AsyncMock

from google.protobuf.json_format import ParseDict
from google.rpc.status_pb2 import Status
from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import ExportTraceServiceRequest
from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import ExportTraceServiceResponse
import pytest

from ddapm_test_agent.agent import make_otlp_http_app
from lapdog.otel import OTLPConverter
from lapdog.self_host.app import INTAKE_KEY
from lapdog.self_host.app import STATE_KEY
from lapdog.self_host.app import STORE_KEY
from lapdog.self_host.app import make_server_app
from lapdog.self_host.clickhouse import ClickHouseClient
from lapdog.self_host.clickhouse import ClickHouseError

from .test_lapdog_otel_intake import drain
from .test_lapdog_otel_intake import query
from .test_lapdog_otel_mapping import CHAT
from .test_lapdog_otel_mapping import attrs
from .test_lapdog_otel_mapping import batch
from .test_lapdog_otel_mapping import span
from .test_otlp_trace_normalization import _otlp_json


def current_span(identifier=1, parent=0, attributes=None):
    item = span(identifier, parent=parent, attributes=attributes)
    item["start_time_unix_nano"] = str(time.time_ns() + identifier)
    item["end_time_unix_nano"] = str(int(item["start_time_unix_nano"]) + 1000)
    return item


async def post(client, payload, encoding="json"):
    if encoding == "json":
        return await client.post("/v1/traces", json=payload)
    if encoding == "otlp-json":
        message = ParseDict(payload, ExportTraceServiceRequest())
        return await client.post("/v1/traces", json=_otlp_json(message))
    body = ParseDict(payload, ExportTraceServiceRequest()).SerializeToString()
    headers = {"Content-Type": "application/x-protobuf"}
    if encoding == "gzip":
        body = gzip.compress(body)
        headers["Content-Encoding"] = "gzip"
    return await client.post("/v1/traces", data=body, headers=headers)


def test_staged_conversion_leaves_accepted_state_unchanged():
    converter = OTLPConverter()
    first = converter.convert(batch(span(2, parent=1))).spans[0]
    retained_bytes = converter.estimated_bytes
    staged, result = converter.stage(batch(span(1)))
    assert result.updates[0]["parent_id"] == "1"
    assert result.updates[0]["trace_id"] == first["trace_id"]
    assert converter.estimated_bytes == retained_bytes
    # A failed write discards staged state; the same retry still contains all corrections.
    _, retry = converter.stage(batch(span(1)))
    assert result == retry
    assert staged.convert(batch(span(1))).spans == []
    assert staged.convert(batch(span(1))).updates == []


@pytest.mark.parametrize("encoding", ["json", "otlp-json", "protobuf", "gzip"])
@pytest.mark.parametrize("explicit_total", [None, 0, 99])
async def test_otlp_direct_intake_and_retry(self_hosted_server, encoding, explicit_total):
    payload = batch(
        current_span(
            attributes={
                **CHAT,
                "gen_ai.usage.prompt_tokens": 7,
                "gen_ai.usage.completion_tokens": 3,
                "gen_ai.input.messages": '[{"role":"user","content":"hello"}]',
                "gen_ai.output.messages": '[{"role":"assistant","content":"answer"}]',
                **({"gen_ai.usage.total_tokens": explicit_total} if explicit_total is not None else {}),
            }
        )
    )
    for _ in range(2):
        response = await post(self_hosted_server, payload, encoding)
        assert response.status == 200, await response.text()
        if encoding in ("json", "otlp-json"):
            assert await response.json() == {}
        else:
            assert ExportTraceServiceResponse.FromString(await response.read()).partial_success.rejected_spans == 0
    stored = await query(self_hosted_server)
    assert len(stored) == 1
    assert stored[0]["metrics"]["input_tokens"] == 7
    assert stored[0]["metrics"]["output_tokens"] == 3
    assert stored[0]["metrics"]["total_tokens"] == (10 if explicit_total is None else explicit_total)
    assert stored[0]["trace"]["total_tokens"] == (10 if explicit_total is None else explicit_total)
    assert stored[0]["meta"]["input"]["messages"] == [{"role": "user", "content": "hello"}]
    assert stored[0]["meta"]["output"]["messages"] == [{"role": "assistant", "content": "answer"}]


@pytest.mark.parametrize("loss", ["restart", "eviction"])
@pytest.mark.parametrize("bridge", [False, True])
async def test_child_retry_keeps_parent_after_converter_state_loss(
    self_hosted_server,
    self_hosted_server_config,
    clickhouse_process,
    aiohttp_client,
    loss,
    bridge,
):
    client = self_hosted_server
    intake = client.app[INTAKE_KEY]
    if loss == "eviction":
        intake.otlp_converter.max_traces = 1
    parent = current_span(1, attributes={"gen_ai.operation.name": "invoke_agent"})
    child = current_span(2, parent=5 if bridge else 1)
    sibling = current_span(3, parent=1)
    sources = [parent, child, sibling]
    if bridge:
        sources.append(current_span(5, parent=1, attributes={"http.request.method": "POST"}))
    assert (await post(client, batch(*sources))).status == 200
    before = {item["span_id"]: item for item in await query(client)}
    assert before["2"]["parent_id"] == "1"
    replacement_client = None
    try:
        if loss == "restart":
            await client.close()
            database = ClickHouseClient(clickhouse_process.url, password=clickhouse_process.password)
            replacement_client = await aiohttp_client(
                make_server_app(
                    self_hosted_server_config,
                    database,
                    enforce_interval=0,
                )
            )
            client = replacement_client
            assert len(await query(client)) == 3
        else:
            other = current_span(4)
            other["trace_id"] = span(trace="ffffffffffffffffffffffffffffffff")["trace_id"]
            assert (await post(client, batch(other))).status == 200
            assert client.app[INTAKE_KEY].otlp_converter.retained_trace_count == 1
        assert (await post(client, batch(child, sibling))).status == 200
        after = {item["span_id"]: item for item in await query(client)}
        assert "1" in after
        assert after["2"]["trace_id"] == before["2"]["trace_id"]
        assert after["2"]["parent_id"] == "1"
        assert after["3"]["parent_id"] == "1"
        # A new unknown parent must not restore the old relationship.
        child["parent_span_id"] = span(6)["span_id"]
        assert (await post(client, batch(child))).status == 200
        assert next(item for item in await query(client) if item["span_id"] == "2")["parent_id"] == "undefined"
        # A later revision can explicitly make the child a root.
        child["parent_span_id"] = ""
        sibling["parent_span_id"] = ""
        assert (await post(client, batch(child, sibling))).status == 200
        after = {item["span_id"]: item for item in await query(client)}
        assert after["2"]["parent_id"] == "undefined"
        assert after["3"]["parent_id"] == "undefined"
    finally:
        if replacement_client is not None:
            await replacement_client.close()


async def test_late_parent_replaces_full_span(self_hosted_server):
    child = current_span(2, parent=1, attributes={**CHAT, "gen_ai.input.messages": '[{"content":"old"}]'})
    assert (await post(self_hosted_server, batch(child))).status == 200
    original = (await query(self_hosted_server))[0]
    child["attributes"] = attrs(CHAT)
    parent = current_span(1, attributes={"gen_ai.operation.name": "invoke_agent"})
    assert (await post(self_hosted_server, batch(parent, child))).status == 200
    stored = {item["span_id"]: item for item in await query(self_hosted_server)}
    assert len(stored) == 2
    assert stored["2"]["parent_id"] == "1"
    assert stored["2"]["trace_id"] == original["trace_id"]
    assert "old" not in json.dumps(stored["2"]["meta"].get("input", {}))


@pytest.mark.parametrize("after_insert", [False, True])
async def test_write_failure_does_not_consume_export(self_hosted_server, monkeypatch, after_insert):
    store = self_hosted_server.app[STORE_KEY]
    intake = self_hosted_server.app[INTAKE_KEY]
    insert = store.insert_spans
    payload = batch(current_span())

    async def fail(spans):
        if after_insert:
            await insert(spans)
        raise ClickHouseError("temporary write failure")

    monkeypatch.setattr(store, "insert_spans", fail)
    response = await post(self_hosted_server, payload, "protobuf")
    assert response.status == 503
    assert Status.FromString(await response.read()).message == "failed to store spans"
    assert intake.otlp_converter.retained_trace_count == 0
    monkeypatch.setattr(store, "insert_spans", insert)
    assert (await post(self_hosted_server, payload)).status == 200
    assert len(await query(self_hosted_server)) == 1


async def test_failed_parent_correction_is_retried(self_hosted_server, monkeypatch):
    child = current_span(2, parent=1)
    assert (await post(self_hosted_server, batch(child))).status == 200
    store = self_hosted_server.app[STORE_KEY]
    insert = store.insert_spans
    monkeypatch.setattr(store, "insert_spans", AsyncMock(side_effect=ClickHouseError("unavailable")))
    parent = batch(current_span(1))
    assert (await post(self_hosted_server, parent)).status == 503
    assert (await query(self_hosted_server))[0]["parent_id"] == "undefined"
    monkeypatch.setattr(store, "insert_spans", insert)
    assert (await post(self_hosted_server, parent)).status == 200
    stored = {item["span_id"]: item for item in await query(self_hosted_server)}
    assert stored["2"]["parent_id"] == "1"


@pytest.mark.parametrize("encoding", ["json", "protobuf"])
async def test_disk_cap_preserves_otlp_encoding_and_retry(self_hosted_server, encoding):
    self_hosted_server.app[STATE_KEY].ingest_paused = True
    intake = self_hosted_server.app[INTAKE_KEY]
    payload = batch(current_span())
    response = await post(self_hosted_server, payload, encoding)
    assert response.status == 503
    assert response.headers["Retry-After"] == "300"
    message = (
        (await response.json())["message"] if encoding == "json" else Status.FromString(await response.read()).message
    )
    assert "disk cap" in message
    assert intake.otlp_converter.retained_trace_count == 0
    self_hosted_server.app[STATE_KEY].ingest_paused = False
    assert (await post(self_hosted_server, payload, encoding)).status == 200
    assert len(await query(self_hosted_server)) == 1


@pytest.mark.parametrize(
    "content_type,body",
    [
        ("application/json", b"{"),
        ("application/x-protobuf", b"\xff"),
        ("application/json", b'{"resourceSpans":[{"scopeSpans":[{"spans":[{"traceId":"invalid"}]}]}]}'),
    ],
)
async def test_malformed_payload_returns_otlp_error(self_hosted_server, content_type, body):
    response = await self_hosted_server.post("/v1/traces", data=body, headers={"Content-Type": content_type})
    assert response.status == 400
    if content_type == "application/json":
        assert (await response.json())["message"]
    else:
        assert Status.FromString(await response.read()).message
    assert await query(self_hosted_server) == []


async def test_concurrent_exports_keep_latest_span(self_hosted_server, monkeypatch):
    store = self_hosted_server.app[STORE_KEY]
    insert = store.insert_spans
    started, release = asyncio.Event(), asyncio.Event()

    async def delay_first(spans):
        if not started.is_set():
            started.set()
            await release.wait()
        return await insert(spans)

    monkeypatch.setattr(store, "insert_spans", delay_first)
    source = current_span(attributes={**CHAT, "gen_ai.input.messages": '[{"content":"old"}]'})
    older = asyncio.ensure_future(post(self_hosted_server, batch(source)))
    await asyncio.wait_for(started.wait(), timeout=5)
    newer_source = copy.deepcopy(source)
    newer_source["attributes"] = attrs({**CHAT, "gen_ai.input.messages": '[{"content":"new"}]'})
    newer = asyncio.ensure_future(post(self_hosted_server, batch(newer_source)))
    try:
        await asyncio.sleep(0)
    finally:
        release.set()
    assert (await older).status == (await newer).status == 200
    stored = await query(self_hosted_server)
    assert len(stored) == 1
    assert stored[0]["meta"]["input"]["messages"][0]["content"] == "new"


async def test_intake_distinguishes_sdk_ownership_from_submission(self_hosted_server):
    response = await post(
        self_hosted_server,
        batch(
            current_span(attributes={"http.request.method": "GET"}),
            current_span(2, attributes={**CHAT, "_dd.llmobs.enabled": 1}),
            current_span(
                3,
                attributes={
                    **CHAT,
                    "_dd.llmobs.submitted": "1",
                    "gen_ai.input.messages": '[{"role":123,"content":"hello"}]',
                },
            ),
            current_span(4, parent=9, attributes={"http.request.method": "GET", "_dd.llmobs.submitted": "1"}),
            current_span(5, parent=4),
        ),
    )
    assert response.status == 200
    stored = {item["span_id"]: item for item in await query(self_hosted_server)}
    assert set(stored) == {"3", "5"}
    assert stored["3"]["kind"] == "llm"
    assert stored["3"]["meta"]["input"]["messages"] == [{"role": "user", "content": "hello"}]
    assert stored["5"]["parent_id"] == "4"


@pytest.mark.parametrize("receiver", ["local", "self-hosted"])
@pytest.mark.parametrize("child_cost", [None, 250_000_000])
async def test_nested_llm_costs_stay_on_their_spans(
    lapdog_agent, self_hosted_server, aiohttp_client, receiver, child_cost
):
    intake = (
        await aiohttp_client(make_otlp_http_app(lapdog_agent.app["agent"]))
        if receiver == "local"
        else self_hosted_server
    )
    queries = lapdog_agent if receiver == "local" else self_hosted_server
    attrs = {
        **CHAT,
        "gen_ai.provider.name": "unpriced-review-provider",
        "gen_ai.request.model": "unpriced-review-model",
        "gen_ai.usage.input_tokens": 7,
        "gen_ai.usage.output_tokens": 3,
    }
    parent = current_span(1, attributes={**attrs, "gen_ai.cost.estimated_total": 250_000_000})
    assert (await post(intake, batch(parent))).status == 200
    before = await query(queries)
    assert before[0]["trace"]["estimated_total_cost"] == 250_000_000
    child_attrs = attrs if child_cost is None else {**attrs, "gen_ai.cost.estimated_total": child_cost}
    child = current_span(2, parent=1, attributes=child_attrs)
    assert (await post(intake, batch(child))).status == 200
    after = {item["span_id"]: item for item in await query(queries)}
    assert after["1"]["kind"] == after["2"]["kind"] == "llm"
    assert after["1"]["metrics"]["estimated_total_cost"] == 250_000_000
    assert after["2"]["metrics"]["estimated_total_cost"] == (child_cost or 0)
    assert after["2"]["trace"]["estimated_total_cost"] == 250_000_000 + (child_cost or 0)


async def test_missing_parent_is_not_taken_from_another_trace(self_hosted_server):
    parent = current_span(1, attributes={"gen_ai.operation.name": "invoke_agent"})
    assert (await post(self_hosted_server, batch(parent))).status == 200
    child = current_span(2, parent=1)
    child["trace_id"] = span(trace="ffffffffffffffffffffffffffffffff")["trace_id"]
    assert (await post(self_hosted_server, batch(child))).status == 200
    stored = {item["span_id"]: item for item in await query(self_hosted_server)}
    assert stored["2"]["parent_id"] == "undefined"


@pytest.mark.parametrize("receiver", ["local", "self-hosted"])
@pytest.mark.parametrize("arrival", ["together", "source-first", "target-first"])
@pytest.mark.parametrize("sdk_trace_id", [None, "11223344556677889900aabbccddeeff"])
async def test_links_use_converted_trace_ids(
    lapdog_agent, self_hosted_server, aiohttp_client, receiver, arrival, sdk_trace_id
):
    intake = (
        await aiohttp_client(make_otlp_http_app(lapdog_agent.app["agent"]))
        if receiver == "local"
        else self_hosted_server
    )
    backend = lapdog_agent if receiver == "local" else self_hosted_server
    attributes = CHAT if sdk_trace_id is None else {**CHAT, "llmobs_trace_id": sdk_trace_id}
    target = current_span(2, attributes=attributes)
    target["trace_id"] = span(trace="ffffffffffffffff1122334455667788")["trace_id"]
    external_trace = "88888888888888881122334455667788"
    source = current_span(1)
    source["links"] = [
        {"trace_id": target["trace_id"], "span_id": target["span_id"]},
        {"trace_id": span(trace=external_trace)["trace_id"], "span_id": span(9)["span_id"]},
    ]
    if arrival == "together":
        assert (await post(intake, batch(source, target))).status == 200
    else:
        first, second = (source, target) if arrival == "source-first" else (target, source)
        assert (await post(intake, batch(first))).status == 200
        assert (await post(intake, batch(second))).status == 200
    stored = {item["span_id"]: item for item in await query(backend)}
    assert stored["1"]["span_links"] == [
        {"trace_id": stored["2"]["trace_id"], "span_id": "2"},
        {"trace_id": external_trace, "span_id": "9"},
    ]
    if sdk_trace_id is not None:
        assert stored["2"]["trace_id"] == sdk_trace_id


@pytest.mark.parametrize("receiver", ["local", "self-hosted"])
@pytest.mark.parametrize("raw_parent", [0, 9])
async def test_sdk_parent_hints_survive_retries(lapdog_agent, self_hosted_server, aiohttp_client, receiver, raw_parent):
    intake = (
        await aiohttp_client(make_otlp_http_app(lapdog_agent.app["agent"]))
        if receiver == "local"
        else self_hosted_server
    )
    backend = lapdog_agent if receiver == "local" else self_hosted_server
    trace_id = "11223344556677889900aabbccddeeff"
    native_parent = {
        "trace_id": trace_id,
        "span_id": "2",
        "parent_id": "undefined",
        "name": "SDK workflow",
        "start_ns": time.time_ns(),
        "duration": 1000,
        "meta": {"span": {"kind": "workflow"}},
        "metrics": {},
    }
    assert (await backend.post("/evp_proxy/v2/api/v2/llmobs", json={"spans": [native_parent]})).status == 200
    child = current_span(
        3, parent=raw_parent, attributes={**CHAT, "llmobs_trace_id": trace_id, "llmobs_parent_id": "2"}
    )
    for _ in range(3):
        assert (await post(intake, batch(child))).status == 200
        stored = {item["span_id"]: item for item in await query(backend)}
        assert stored["3"]["parent_id"] == "2"
        assert stored["3"]["trace_id"] == trace_id
    child["attributes"] = attrs({**CHAT, "llmobs_trace_id": trace_id, "llmobs_parent_id": "4"})
    assert (await post(intake, batch(child))).status == 200
    stored = {item["span_id"]: item for item in await query(backend)}
    assert stored["3"]["parent_id"] == "4"


@pytest.mark.parametrize("receiver", ["local", "self-hosted"])
@pytest.mark.parametrize("loss", ["target-expiry", "all-expiry", "reset"])
@pytest.mark.parametrize("sdk_trace_id", [None, "11223344556677889900aabbccddeeff"])
@pytest.mark.parametrize("new_source", [False, True])
async def test_resolved_links_survive_cache_loss(
    lapdog_agent,
    self_hosted_server,
    self_hosted_server_config,
    clickhouse_process,
    aiohttp_client,
    receiver,
    loss,
    sdk_trace_id,
    new_source,
):
    local = receiver == "local"
    intake = await aiohttp_client(make_otlp_http_app(lapdog_agent.app["agent"])) if local else self_hosted_server
    backend = lapdog_agent if local else self_hosted_server
    if local:
        lapdog_agent.app["lapdog_forwarding"].configure_self_hosted(
            str(self_hosted_server.make_url("")).rstrip("/"), False
        )
    converter = (
        lapdog_agent.app["lapdog_otlp_intake"].converter if local else self_hosted_server.app[INTAKE_KEY].otlp_converter
    )
    now = [0.0]
    converter.clock = lambda: now[0]
    target = current_span(2, attributes={**CHAT, **({"llmobs_trace_id": sdk_trace_id} if sdk_trace_id else {})})
    target["trace_id"] = span(trace="ffffffffffffffff1122334455667788")["trace_id"]
    source = current_span(3)
    source["links"] = [
        {"trace_id": target["trace_id"], "span_id": target["span_id"], "attributes": attrs({"label": "old"})},
        {"trace_id": span(trace="88888888888888881122334455667788")["trace_id"], "span_id": span(9)["span_id"]},
    ]
    assert (await post(intake, batch(target))).status == 200
    now[0] = 100
    if not new_source:
        assert (await post(intake, batch(source))).status == 200
    await drain(lapdog_agent)
    stored = {item["span_id"]: item for item in await query(backend)}
    expected = stored["2"]["trace_id"]
    if new_source:
        assert set(stored) == {"2"}
    else:
        assert stored["3"]["span_links"][0]["trace_id"] == expected
    restarted = None
    try:
        if loss == "reset":
            if local:
                converter.clear()
            else:
                await self_hosted_server.close()
                database = ClickHouseClient(clickhouse_process.url, password=clickhouse_process.password)
                restarted = await aiohttp_client(
                    make_server_app(self_hosted_server_config, database, enforce_interval=0)
                )
                intake = backend = restarted
        else:
            now[0] = 301 if loss == "target-expiry" else 401
        source["links"][0]["attributes"] = attrs({"label": "new"})
        for _ in range(2):
            assert (await post(intake, batch(source))).status == 200
            await drain(lapdog_agent)
            stored = {item["span_id"]: item for item in await query(backend)}
            assert len(stored) == 2
            assert stored["3"]["span_links"] == [
                {"trace_id": expected, "span_id": "2", "attributes": {"label": "new"}},
                {"trace_id": "88888888888888881122334455667788", "span_id": "9"},
            ]
            if local:
                memory = lapdog_agent.app["llmobs_event_platform_api"].get_llmobs_spans()
                assert (
                    next(item for item in memory if item["span_id"] == "3")["span_links"] == stored["3"]["span_links"]
                )
        # A changed original target must not inherit a previously resolved ID.
        source["links"].reverse()
        source["links"][1]["trace_id"] = span(trace="77777777777777771122334455667788")["trace_id"]
        assert (await post(intake, batch(source))).status == 200
        await drain(lapdog_agent)
        stored = {item["span_id"]: item for item in await query(backend)}
        assert stored["3"]["span_links"][1]["trace_id"] == "77777777777777771122334455667788"
    finally:
        if restarted is not None:
            await restarted.close()


@pytest.mark.parametrize("after_insert", [False, True])
async def test_failed_link_correction_is_retried(self_hosted_server, monkeypatch, after_insert):
    target = current_span(2)
    target["trace_id"] = span(trace="ffffffffffffffff1122334455667788")["trace_id"]
    source = current_span(1)
    source["links"] = [{"trace_id": target["trace_id"], "span_id": target["span_id"]}]
    assert (await post(self_hosted_server, batch(source))).status == 200
    store = self_hosted_server.app[STORE_KEY]
    insert = store.insert_spans

    async def fail(spans):
        if after_insert:
            await insert(spans)
        raise ClickHouseError("temporary write failure")

    monkeypatch.setattr(store, "insert_spans", fail)
    assert (await post(self_hosted_server, batch(target))).status == 503
    _, retry = self_hosted_server.app[INTAKE_KEY].otlp_converter.stage(batch(target))
    assert len(retry.spans) == len(retry.updates) == 1
    monkeypatch.setattr(store, "insert_spans", insert)
    assert (await post(self_hosted_server, batch(target))).status == 200
    stored = {item["span_id"]: item for item in await query(self_hosted_server)}
    assert stored["1"]["span_links"] == [{"trace_id": stored["2"]["trace_id"], "span_id": "2"}]
