"""Store converted OTel spans for Lapdog queries and forward native LLMObs payloads.

Conversion runs once during intake. Late exports replace complete spans so old
parents, messages, and cost estimates do not remain in local or remote storage.
"""

from typing import Optional

from aiohttp import web

from ..forwarding import Forwarding
from ..llmobs_event_platform import InMemorySpanBackend
from ._model import Json
from .converter import OTLPConverter
from .spans import prepare_span


class OTLPIntake:
    def __init__(self, memory: InMemorySpanBackend, forwarding: Forwarding) -> None:
        self.memory = memory
        self.forwarding = forwarding
        self.converter = OTLPConverter()

    def ingest(self, request: web.Request, payload: Json) -> None:
        result = self.converter.convert(payload, session_token=request.get("session_token"))
        spans = [prepare_span(span) for span in result.spans + result.updates]
        self.memory.store_converted_spans(request, spans)
        self.forwarding.forward_application_spans(spans)

    def reset_session(self, token: Optional[str]) -> None:
        self.converter.clear_session(token)
        self.memory.reset_converted_session(token)
