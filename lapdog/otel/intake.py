"""Store converted OTel spans for Lapdog queries and forward native LLMObs payloads.

Conversion runs once during intake. Late exports replace complete spans so old
parents, messages, and cost estimates do not remain in local or remote storage.
"""

from decimal import Decimal
from decimal import ROUND_HALF_UP
from typing import Optional

from aiohttp import web

from ..forwarding import Forwarding
from ..llmobs_event_platform import InMemorySpanBackend
from ..llmobs_event_platform import remap_sdk_span_to_ui_format
from ..model_pricing import estimate_span_cost
from ._model import Json
from .converter import OTLPConverter


def prepare_span(span: Json) -> Json:
    """Normalize token aliases and USD overrides before local pricing and storage."""
    metrics = span["metrics"]
    for alias, canonical in (("prompt_tokens", "input_tokens"), ("completion_tokens", "output_tokens")):
        if alias in metrics:
            metrics.setdefault(canonical, metrics.pop(alias))
    for key in list(metrics):
        if key.endswith("_cost") and not key.startswith("estimated_"):
            target = "estimated_" + key
            metrics[target] = int(
                (Decimal(str(metrics.pop(key))) * 1_000_000_000).quantize(Decimal(1), rounding=ROUND_HALF_UP)
            )
    estimate_span_cost(span)
    meta = span["meta"]
    for name in ("type", "message", "stack"):
        key = "error." + name
        if key in meta:
            meta.setdefault("error", {})[name] = meta.pop(key)
    remap_sdk_span_to_ui_format(span)
    return span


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
