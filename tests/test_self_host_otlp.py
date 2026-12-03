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

from lapdog.otel import OTLPConverter
from lapdog.self_host.app import INTAKE_KEY
from lapdog.self_host.app import STATE_KEY
from lapdog.self_host.app import STORE_KEY
from lapdog.self_host.app import make_server_app
from lapdog.self_host.clickhouse import ClickHouseClient
from lapdog.self_host.clickhouse import ClickHouseError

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
async def test_otlp_direct_intake_and_retry(self_hosted_server, encoding):
    payload = batch(
        current_span(
            attributes={
                **CHAT,
                "gen_ai.usage.prompt_tokens": 7,
                "gen_ai.usage.completion_tokens": 3,
                "gen_ai.input.messages": '[{"role":"user","content":"hello"}]',
                "gen_ai.output.messages": '[{"role":"assistant","content":"answer"}]',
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
    assert stored[0]["meta"]["input"]["messages"] == [{"role": "user", "content": "hello"}]
    assert stored[0]["meta"]["output"]["messages"] == [{"role": "assistant", "content": "answer"}]


async def test_retry_after_receiver_restart_keeps_identity(
    self_hosted_server, self_hosted_server_config, clickhouse_process, aiohttp_client
):
    payload = batch(current_span())
    assert (await post(self_hosted_server, payload)).status == 200
    original = (await query(self_hosted_server))[0]
    await self_hosted_server.close()
    client = ClickHouseClient(clickhouse_process.url, password=clickhouse_process.password)
    restarted = await aiohttp_client(make_server_app(self_hosted_server_config, client, enforce_interval=0))
    assert (await post(restarted, payload)).status == 200
    stored = await query(restarted)
    assert len(stored) == 1
    assert stored[0]["trace_id"] == original["trace_id"]
    assert stored[0]["span_id"] == original["span_id"]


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
        ),
    )
    assert response.status == 200
    stored = await query(self_hosted_server)
    assert len(stored) == 1
    assert stored[0]["span_id"] == "3"
    assert stored[0]["kind"] == "llm"
    assert stored[0]["meta"]["input"]["messages"] == [{"role": "user", "content": "hello"}]
