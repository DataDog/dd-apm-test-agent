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
from .converter import restore_links
from .converter import restore_parents
from .converter import unresolved_link_targets
from .spans import prepare_span


class OTLPIntake:
    def __init__(self, memory: InMemorySpanBackend, forwarding: Forwarding) -> None:
        self.memory = memory
        self.forwarding = forwarding
        self.converter = OTLPConverter()

    def ingest(self, request: web.Request, payload: Json) -> None:
        token = request.get("session_token")

        def lookup(trace_id: str, span_id: str) -> Optional[Json]:
            return self.memory.get_converted_span(token, trace_id, span_id)

        result = self.converter.convert(
            payload, session_token=token, is_retained=lambda trace_id, span_id: lookup(trace_id, span_id) is not None
        )
        spans = [prepare_span(span) for span in result.spans + result.updates]
        replays = [prepare_span(span) for span in result.replays]
        restore_parents(spans + replays, result.unresolved_parents, lookup)
        targets = self.memory.get_converted_targets(token, unresolved_link_targets(spans + replays))
        restore_links(spans + replays, lookup, targets)
        self.memory.store_converted_spans(request, spans + replays)
        self.converter.remember_stored_context(spans + replays, session_token=token)
        self.forwarding.forward_application_spans(spans)

    def reset_session(self, token: Optional[str]) -> None:
        self.converter.clear_session(token)
        self.memory.reset_converted_session(token)
