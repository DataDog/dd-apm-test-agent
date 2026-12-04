import base64
import gzip
import json
from unittest.mock import Mock

from aiohttp import web
from google.protobuf.json_format import MessageToDict
from google.rpc.status_pb2 import Status
from grpc import aio as grpc_aio
from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import ExportTraceServiceRequest
from opentelemetry.proto.collector.trace.v1.trace_service_pb2_grpc import TraceServiceStub
from opentelemetry.proto.common.v1.common_pb2 import AnyValue
from opentelemetry.proto.common.v1.common_pb2 import ArrayValue
from opentelemetry.proto.common.v1.common_pb2 import KeyValue
from opentelemetry.proto.common.v1.common_pb2 import KeyValueList
from opentelemetry.proto.trace.v1.trace_pb2 import Span
import pytest

from ddapm_test_agent.agent import make_otlp_grpc_server_async
from ddapm_test_agent.agent import make_otlp_http_app
from ddapm_test_agent.traces_otlp import decode_traces_request
from ddapm_test_agent.traces_otlp import traces_response


@pytest.fixture
def export_request():
    request = ExportTraceServiceRequest()
    resource = request.resource_spans.add(schema_url="https://example.test/resource-schema")
    resource.resource.attributes.extend(
        [
            KeyValue(key="service.name", value=AnyValue(string_value="normalization-test")),
            KeyValue(key="process.pid", value=AnyValue(int_value=123)),
        ]
    )
    scope = resource.scope_spans.add(schema_url="https://example.test/scope-schema")
    scope.scope.name = "fixture.scope"
    scope.scope.version = "1.0"
    scope.scope.attributes.append(KeyValue(key="scope.attribute", value=AnyValue(bool_value=True)))
    span = scope.spans.add(
        trace_id=bytes.fromhex("1234567890abcdef1122334455667788"),
        span_id=bytes.fromhex("1234567890abcdef"),
        parent_span_id=bytes.fromhex("1122334455667788"),
        name="chat fixture-model",
        kind=Span.SPAN_KIND_CLIENT,
        start_time_unix_nano=1795445970703001344,
        end_time_unix_nano=1795445970703002345,
        trace_state="vendor=value",
        flags=257,
        dropped_attributes_count=2,
    )
    span.attributes.extend(
        [
            KeyValue(key="gen_ai.operation.name", value=AnyValue(string_value="chat")),
            KeyValue(key="large.integer", value=AnyValue(int_value=9007199254740993)),
            KeyValue(key="binary", value=AnyValue(bytes_value=b"\x00\xff\x01")),
            KeyValue(key="ratio", value=AnyValue(double_value=0.25)),
            KeyValue(key="enabled", value=AnyValue(bool_value=True)),
            KeyValue(
                key="array",
                value=AnyValue(array_value=ArrayValue(values=[AnyValue(int_value=1), AnyValue(string_value="two")])),
            ),
            KeyValue(
                key="nested",
                value=AnyValue(
                    kvlist_value=KeyValueList(
                        values=[KeyValue(key="traceId", value=AnyValue(string_value="user data, not an ID"))]
                    )
                ),
            ),
        ]
    )
    event = span.events.add(name="gen_ai.client.inference.operation.details", time_unix_nano=1795445970703002344)
    event.attributes.append(KeyValue(key="gen_ai.input.messages", value=AnyValue(string_value='[{"content":"hello"}]')))
    span.links.add(
        trace_id=bytes.fromhex("ffffffffffffffffffffffffffffffff"),
        span_id=bytes.fromhex("eeeeeeeeeeeeeeee"),
        trace_state="link=value",
        flags=257,
    )
    span.status.code = 2
    span.status.message = "fixture failure"
    return request


def _otlp_json(request):
    payload = MessageToDict(request, use_integers_for_enums=True)
    for resource in payload.get("resourceSpans", []):
        for scope in resource.get("scopeSpans", []):
            for span in scope.get("spans", []):
                for item in [span, *span.get("links", [])]:
                    for key in ("traceId", "spanId", "parentSpanId"):
                        if key in item:
                            item[key] = base64.b64decode(item[key]).hex().upper()
    return payload


@pytest.mark.parametrize("encoding", ["protobuf", "otlp-json", "legacy-json"])
def test_normalizes_complete_payload(export_request, encoding):
    expected = MessageToDict(export_request, preserving_proto_field_name=True)
    if encoding == "protobuf":
        body, content_type = export_request.SerializeToString(), "application/x-protobuf"
    elif encoding == "otlp-json":
        body, content_type = json.dumps(_otlp_json(export_request)).encode(), "application/json; charset=utf-8"
    else:
        body, content_type = json.dumps(expected).encode(), "application/json"

    assert decode_traces_request(body, content_type) == expected


def test_unknown_json_fields_are_ignored(export_request):
    payload = _otlp_json(export_request)
    payload["futureExportField"] = {"traceId": "not an ID"}
    span = payload["resourceSpans"][0]["scopeSpans"][0]["spans"][0]
    span["futureSpanField"] = {"spanId": "not an ID"}
    assert decode_traces_request(json.dumps(payload).encode(), "application/json") == MessageToDict(
        export_request, preserving_proto_field_name=True
    )


@pytest.mark.parametrize("field,value", [("traceId", "zz" * 16), ("spanId", "1234"), ("parentSpanId", 123)])
def test_invalid_json_ids_are_rejected(export_request, field, value):
    payload = _otlp_json(export_request)
    payload["resourceSpans"][0]["scopeSpans"][0]["spans"][0][field] = value
    with pytest.raises(ValueError, match="must encode"):
        decode_traces_request(json.dumps(payload).encode(), "application/json")


@pytest.fixture
async def otlp_receiver(agent_app, aiohttp_client, loop):
    agent = agent_app.app["agent"]
    client = await aiohttp_client(make_otlp_http_app(agent))
    return agent, client


@pytest.mark.parametrize("encoding", ["protobuf", "json", "gzip"])
async def test_listener_receives_normalized_traces_once(otlp_receiver, export_request, encoding):
    agent, client = otlp_receiver
    listener = Mock()
    agent.otlp_trace_listener = listener
    protobuf_body = export_request.SerializeToString()
    body = json.dumps(_otlp_json(export_request)).encode() if encoding == "json" else protobuf_body
    raw_body = body
    headers = {
        "Content-Type": "application/json; charset=utf-8" if encoding == "json" else "application/x-protobuf",
        "X-Datadog-Test-Session-Token": "normalization-session",
    }
    if encoding == "gzip":
        body = gzip.compress(body)
        headers["Content-Encoding"] = "gzip"
    response = await client.post("/v1/traces", data=body, headers=headers)
    assert response.status == 200
    if encoding == "json":
        assert response.content_type == "application/json"
        assert await response.json() == {}
    else:
        assert response.content_type == "application/x-protobuf"
        assert await response.read() == b""

    listener.assert_called_once()
    request, payload = listener.call_args[0]
    assert request["session_token"] == "normalization-session"
    assert agent._request_data(request) == raw_body
    assert payload == MessageToDict(export_request, preserving_proto_field_name=True)

    response = await client.get("/test/session/traces", headers=headers)
    assert await response.json() == [payload]
    response = await client.get("/test/session/traces", headers={"X-Datadog-Test-Session-Token": "other-session"})
    assert await response.json() == []
    listener.assert_called_once()


async def test_listener_is_optional(otlp_receiver, export_request):
    agent, client = otlp_receiver
    assert agent.otlp_trace_listener is None
    response = await client.post("/v1/traces", json=_otlp_json(export_request))
    assert response.status == 200
    response = await client.get("/test/session/traces")
    assert await response.json() == [MessageToDict(export_request, preserving_proto_field_name=True)]


@pytest.mark.parametrize("content_type,body", [("application/json", b"[]"), ("application/x-protobuf", b"\xff")])
async def test_invalid_input_returns_otlp_status(otlp_receiver, content_type, body):
    agent, client = otlp_receiver
    listener = Mock()
    agent.otlp_trace_listener = listener
    response = await client.post("/v1/traces", data=body, headers={"Content-Type": content_type})
    assert response.status == 400
    assert response.content_type == content_type
    if content_type == "application/json":
        assert (await response.json())["message"]
    else:
        status = Status.FromString(await response.read())
        assert status.message
    listener.assert_not_called()


async def test_listener_failure_keeps_capture_and_returns_failure(otlp_receiver, export_request):
    agent, client = otlp_receiver
    agent.otlp_trace_listener = Mock(side_effect=RuntimeError("fixture listener failure"))
    response = await client.post("/v1/traces", json=_otlp_json(export_request))
    assert response.status == 500
    assert (await response.json())["message"] == "Failed to process OTLP traces"
    response = await client.get("/test/session/traces")
    assert await response.json() == [MessageToDict(export_request, preserving_proto_field_name=True)]


async def test_listener_mutation_does_not_change_raw_capture(otlp_receiver, export_request):
    agent, client = otlp_receiver

    def clear_decoded_payload(request, payload):
        payload.clear()

    agent.otlp_trace_listener = clear_decoded_payload
    response = await client.post("/v1/traces", json=_otlp_json(export_request))
    assert response.status == 200
    response = await client.get("/test/session/traces")
    assert await response.json() == [MessageToDict(export_request, preserving_proto_field_name=True)]


async def test_grpc_uses_the_same_listener_and_session(otlp_receiver, export_request, available_port):
    agent, client = otlp_receiver
    listener = Mock()
    agent.otlp_trace_listener = listener
    grpc_port = int(available_port)
    server = await make_otlp_grpc_server_async(agent, http_port=client.server.port, grpc_port=grpc_port)
    try:
        async with grpc_aio.insecure_channel(f"127.0.0.1:{grpc_port}") as channel:
            response = await TraceServiceStub(channel).Export(
                export_request, metadata=[("x-datadog-test-session-token", "grpc-session")]
            )
            assert response.partial_success.rejected_spans == 0
        listener.assert_called_once()
        request, payload = listener.call_args[0]
        assert request["session_token"] == "grpc-session"
        assert agent._request_data(request) == export_request.SerializeToString()
        assert payload == MessageToDict(export_request, preserving_proto_field_name=True)
    finally:
        await server.stop(0)


async def test_grpc_preserves_otlp_status_errors(agent_app, aiohttp_server, export_request, available_port):
    message = "invalid trace: " + "\u00e9" * 200

    async def reject(request):
        return traces_response(request.content_type, status=400, error_message=message)

    app = web.Application()
    app.router.add_post("/v1/traces", reject)
    http = await aiohttp_server(app)
    grpc_port = int(available_port)
    server = await make_otlp_grpc_server_async(agent_app.app["agent"], http_port=http.port, grpc_port=grpc_port)
    try:
        async with grpc_aio.insecure_channel(f"127.0.0.1:{grpc_port}") as channel:
            call = TraceServiceStub(channel).Export(export_request)
            response = await call
            metadata = {key: value for key, value in await call.trailing_metadata()}
            assert metadata["http-status"] == "400"
            assert response.partial_success.rejected_spans == 1
            assert response.partial_success.error_message == f"HTTP 400: {message}"
    finally:
        await server.stop(0)
