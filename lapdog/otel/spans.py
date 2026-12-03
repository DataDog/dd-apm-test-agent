"""Prepare converted OTel spans for local and self-hosted LLMObs storage."""

from decimal import Decimal
from decimal import ROUND_HALF_UP

from ..llmobs_event_platform import remap_sdk_span_to_ui_format
from ..model_pricing import estimate_span_cost
from ._model import Json


def prepare_span(span: Json) -> Json:
    """Normalize token aliases, USD overrides, and errors before pricing and storage."""
    metrics = span["metrics"]
    for alias, canonical in (("prompt_tokens", "input_tokens"), ("completion_tokens", "output_tokens")):
        if alias in metrics:
            metrics.setdefault(canonical, metrics.pop(alias))
    if "input_tokens" in metrics or "output_tokens" in metrics:
        metrics.setdefault("total_tokens", metrics.get("input_tokens", 0) + metrics.get("output_tokens", 0))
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
