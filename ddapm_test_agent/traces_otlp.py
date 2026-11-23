"""OTLP Traces handling for the test agent."""

import base64
import json
import logging
from typing import Any
from typing import Dict
from typing import Optional

from aiohttp import ClientSession
from aiohttp import web
from google.protobuf.descriptor import Descriptor
from google.protobuf.descriptor import FieldDescriptor
from google.protobuf.json_format import MessageToDict
from google.protobuf.json_format import ParseDict
from google.protobuf.message import DecodeError
from google.rpc.status_pb2 import Status
from grpc import aio as grpc_aio
from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import ExportTraceServiceRequest
from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import ExportTraceServiceResponse
from opentelemetry.proto.collector.trace.v1.trace_service_pb2_grpc import TraceServiceServicer


TRACES_ENDPOINT = "/v1/traces"

_ID_SIZES = {"trace_id": 16, "span_id": 8, "parent_span_id": 8}


log = logging.getLogger(__name__)

OTLPTracePayload = Dict[str, Any]


def _json_ids_to_base64(message: Any, descriptor: Descriptor) -> None:
    """Adapt OTLP hex IDs to protobuf JSON, touching only declared message fields.

    Also accept the base64 IDs used by the test agent's existing JSON clients.
    Attribute values, including bytes_value and user-defined keys, are unchanged.
    """
    if not isinstance(message, dict):
        return
    for field in descriptor.fields:
        for key in {field.name, field.json_name}:
            if key not in message:
                continue
            value = message[key]
            if field.type == FieldDescriptor.TYPE_BYTES and field.name in _ID_SIZES:
                if value is None:
                    continue
                size = _ID_SIZES[field.name]
                try:
                    if not isinstance(value, str):
                        raise ValueError
                    decoded = bytes.fromhex(value) if len(value) == size * 2 else base64.b64decode(value, validate=True)
                    if decoded and len(decoded) != size:
                        raise ValueError
                except ValueError:
                    raise ValueError(f"{key} must encode {size} bytes as hex or base64") from None
                message[key] = base64.b64encode(decoded).decode("ascii")
            elif field.message_type is not None:
                for item in value if isinstance(value, list) else [value]:
                    _json_ids_to_base64(item, field.message_type)


def decode_traces_request(request_body: bytes, content_type: str) -> OTLPTracePayload:
    """Decode traces to the existing snake_case, base64-ID capture representation."""
    content_type = content_type.split(";", 1)[0].strip().lower()
    export_request = ExportTraceServiceRequest()
    if content_type == "application/json":
        parsed_json = json.loads(request_body)
        if not isinstance(parsed_json, dict):
            raise ValueError("JSON payload must be an object")
        _json_ids_to_base64(parsed_json, export_request.DESCRIPTOR)
        ParseDict(parsed_json, export_request, ignore_unknown_fields=True)
    elif content_type == "application/x-protobuf":
        export_request.ParseFromString(request_body)
    else:
        raise ValueError(f"Content-Type must be application/x-protobuf or application/json, got {content_type}")
    return protobuf_to_dict(export_request)


def traces_response(content_type: str, status: int = 200, error_message: Optional[str] = None) -> web.Response:
    """Use the request encoding for OTLP success and google.rpc.Status error responses."""
    message = Status(message=error_message) if error_message is not None else ExportTraceServiceResponse()
    if content_type.split(";", 1)[0].strip().lower() == "application/json":
        return web.json_response(MessageToDict(message), status=status)
    return web.Response(body=message.SerializeToString(), status=status, content_type="application/x-protobuf")


def protobuf_to_dict(pb_obj: Any) -> Dict[str, Any]:
    return MessageToDict(pb_obj, preserving_proto_field_name=True)


class OTLPTracesGRPCServicer(TraceServiceServicer):

    def __init__(self, http_port: int):
        self.http_url = f"http://127.0.0.1:{http_port}"

    def _count_spans(self, request: ExportTraceServiceRequest) -> int:
        return sum(
            len(scope_span.spans)
            for resource_span in request.resource_spans
            for scope_span in resource_span.scope_spans
        )

    async def Export(
        self, request: ExportTraceServiceRequest, context: grpc_aio.ServicerContext
    ) -> ExportTraceServiceResponse:
        try:
            protobuf_data = request.SerializeToString()
            headers = {"Content-Type": "application/x-protobuf"}
            metadata = dict(context.invocation_metadata())
            token = metadata.get("x-datadog-test-session-token", metadata.get("session-token"))
            if token is not None:
                headers["X-Datadog-Test-Session-Token"] = token
            async with ClientSession(self.http_url) as session:
                async with session.post(TRACES_ENDPOINT, headers=headers, data=protobuf_data) as resp:
                    context.set_trailing_metadata([("http-status", str(resp.status))])
                    response = ExportTraceServiceResponse()
                    if resp.status >= 400:
                        response.partial_success.rejected_spans = self._count_spans(request)
                        body = await resp.read()
                        if resp.content_type == "application/x-protobuf":
                            try:
                                error_message = Status.FromString(body).message
                            except DecodeError:
                                error_message = body.decode("utf-8", errors="replace")
                        else:
                            error_message = body.decode("utf-8", errors="replace")
                        response.partial_success.error_message = f"HTTP {resp.status}: {error_message}"
                    return response
        except Exception as e:
            context.set_trailing_metadata([("http-status", "500"), ("error", str(e))])
            response = ExportTraceServiceResponse()
            response.partial_success.rejected_spans = self._count_spans(request)
            response.partial_success.error_message = f"Forward failed: {str(e)}"
            return response
