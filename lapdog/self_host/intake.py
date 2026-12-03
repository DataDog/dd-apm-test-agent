"""LLMObs span intake for ``lapdog server``.

Accepts both the agentless paths ddtrace uses with ``DD_LLMOBS_OVERRIDE_ORIGIN``
(``/api/v2/llmobs``) and the agent EVP-proxy paths (``/evp_proxy/v2/...``).
Also accepts OTLP/HTTP traces at ``/v1/traces``.
"""

import asyncio
import logging
from typing import Any
from typing import List
from typing import Optional

from aiohttp import web
from google.protobuf.json_format import ParseError
from google.protobuf.message import DecodeError

from ddapm_test_agent.llmobs_trace import decode_llmobs_payload
from ddapm_test_agent.traces_otlp import TRACES_ENDPOINT
from ddapm_test_agent.traces_otlp import decode_traces_request
from ddapm_test_agent.traces_otlp import traces_response

from ..llmobs_event_platform import extract_span_updates
from ..llmobs_event_platform import extract_spans_from_events
from ..otel import OTLPConverter
from ..otel.spans import prepare_span
from .clickhouse import ClickHouseError
from .retention import ServerState
from .store import ClickHouseSpanBackend


log = logging.getLogger(__name__)

_SPAN_PREFIXES = ("", "/evp_proxy/v2", "/evp_proxy/v4")
SPAN_PATHS = [f"{prefix}/api/v2/llmobs" for prefix in _SPAN_PREFIXES]
UPDATE_PATHS = [f"{path}/update" for path in SPAN_PATHS]
EVAL_PATHS = [
    f"{prefix}/api/intake/llm-obs/{version}/eval-metric" for prefix in ("", "/evp_proxy/v2") for version in ("v1", "v2")
]
INGEST_PATHS = frozenset(SPAN_PATHS + UPDATE_PATHS + EVAL_PATHS + [TRACES_ENDPOINT])
_PAUSED_MESSAGE = "lapdog server is at its disk cap; ingest is paused"


class IntakeAPI:
    def __init__(self, store: ClickHouseSpanBackend, state: ServerState) -> None:
        self.store = store
        self.state = state
        self.otlp_converter = OTLPConverter()
        self._otlp_lock = asyncio.Lock()

    def _paused(self, otlp_content_type: Optional[str] = None) -> Optional[web.Response]:
        if self.state.ingest_paused:
            if otlp_content_type is not None:
                response = traces_response(otlp_content_type, status=503, error_message=_PAUSED_MESSAGE)
                response.headers["Retry-After"] = "300"
                return response
            return web.json_response(
                {"error": _PAUSED_MESSAGE},
                status=503,
                headers={"Retry-After": "300"},
            )
        return None

    async def handle_otlp_traces(self, request: web.Request) -> web.Response:
        """Accept OTLP traces on the existing HTTP port and store full LLMObs spans."""
        try:
            payload = decode_traces_request(await request.read(), request.content_type)
        except (ValueError, TypeError, DecodeError, ParseError) as error:
            return traces_response(request.content_type, status=400, error_message=str(error))
        async with self._otlp_lock:
            paused = self._paused(request.content_type)
            if paused is not None:
                return paused
            staged, result = self.otlp_converter.stage(payload)
            spans = [prepare_span(span) for span in result.spans + result.updates]
            try:
                if spans:
                    await self.store.restore_otlp_parents(spans, result.unresolved_parents)
                    await self.store.insert_spans(spans)
                    staged.remember_stored_parents(spans)
            except ClickHouseError as error:
                log.error("Failed to store %d OTLP spans: %s", len(spans), error)
                return traces_response(request.content_type, status=503, error_message="failed to store spans")
            self.otlp_converter = staged
        return traces_response(request.content_type)

    async def handle_spans(self, request: web.Request) -> web.Response:
        paused = self._paused()
        if paused is not None:
            return paused
        data = await request.read()
        spans = extract_spans_from_events(decode_llmobs_payload(data, request.content_type or ""))
        try:
            await self.store.insert_spans(spans)
        except ClickHouseError as e:
            log.error("Failed to store %d spans: %s", len(spans), e)
            return web.json_response({"error": "failed to store spans"}, status=503)
        return web.json_response({})

    async def handle_update(self, request: web.Request) -> web.Response:
        paused = self._paused()
        if paused is not None:
            return paused
        data = await request.read()
        updates = extract_span_updates(decode_llmobs_payload(data, request.content_type or ""))
        try:
            updated = await self.store.update_spans(updates)
        except ClickHouseError as e:
            log.error("Failed to update spans: %s", e)
            return web.json_response({"error": "failed to update spans"}, status=503)
        return web.json_response({"updated": updated})

    async def handle_eval_metric(self, request: web.Request) -> web.Response:
        # Evaluations aren't stored yet; accept them so SDKs don't retry or log errors.
        await request.read()
        return web.json_response({})

    def get_routes(self) -> List[Any]:
        routes = [web.post(path, self.handle_spans) for path in SPAN_PATHS]
        routes += [web.post(path, self.handle_update) for path in UPDATE_PATHS]
        routes += [web.post(path, self.handle_eval_metric) for path in EVAL_PATHS]
        routes.append(web.post(TRACES_ENDPOINT, self.handle_otlp_traces))
        return routes
