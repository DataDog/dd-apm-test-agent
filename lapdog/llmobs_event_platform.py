"""LLM Observability Event Platform API."""

import base64
import binascii
from collections import defaultdict
import copy
from datetime import datetime
import json
import logging
import math
import re
import statistics
import time
from typing import Any
from typing import Dict
from typing import Iterator
from typing import List
from typing import NamedTuple
from typing import Optional
from typing import Protocol
from typing import Set
from typing import TYPE_CHECKING
from typing import Tuple
import uuid

from aiohttp import web
from aiohttp.web import Request

from ddapm_test_agent.cors import with_cors
from ddapm_test_agent.llmobs_trace import decode_llmobs_payload

from . import llmobs_query_parser
from ._clock import monotonic_wall_ns
from .model_pricing import COST_METRIC_KEYS
from .model_pricing import estimate_span_cost
from .span_store import estimate_size

if TYPE_CHECKING:
    from ddapm_test_agent.agent import Agent

    from .claude_hooks import ClaudeHooksAPI

log = logging.getLogger(__name__)

_DECODED_SPANS_KEY = "_lapdog_llmobs_spans"


def _deep_merge(source: Dict[str, Any], target: Dict[str, Any]) -> None:
    """Recursively merge source into target. Overwrites non-dict values."""
    for key, value in source.items():
        if key in target and isinstance(target[key], dict) and isinstance(value, dict):
            _deep_merge(value, target[key])
        else:
            target[key] = value


def extract_spans_from_events(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Extract individual spans from LLMObs event payloads."""
    spans = []
    for event in events:
        event_ml_app = event.get("ml_app", "")
        event_tags = event.get("tags", [])

        for span in event.get("spans", []):
            span_tags = span.get("tags", [])
            if event_tags:
                span_tags = list(set(span_tags + event_tags))
            span["tags"] = span_tags
            span = remap_sdk_span_to_ui_format(span, event_ml_app)
            spans.append(span)
    return spans


def _resolve_span_kind(span: Dict[str, Any]) -> str:
    """Resolve the LLMObs span kind from a span dict.

    The canonical shape is the nested ``meta["span"]["kind"]`` form that the
    ddtrace LLMObs writer emits today. Some SDK paths and manual senders
    instead set the flat ``meta["span.kind"]`` key (the same dotted form APM
    uses for OpenTelemetry span kind on regular trace spans). Tolerating
    both keeps tool / agent / workflow spans from being silently coerced
    back to ``llm`` when the wire format isn't strictly nested.
    """
    meta = span.get("meta")
    if isinstance(meta, dict):
        nested = meta.get("span")
        if isinstance(nested, dict):
            kind = nested.get("kind")
            if isinstance(kind, str) and kind:
                return kind
        flat = meta.get("span.kind")
        if isinstance(flat, str) and flat:
            return flat
    return "llm"


def _first_present(item: Dict[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in item:
            return item[key]
    return None


def _otel_value(value: Dict[str, Any]) -> Any:
    if not isinstance(value, dict):
        return value
    for key in ("stringValue", "string_value"):
        if key in value:
            return value[key]
    for key in ("intValue", "int_value"):
        if key in value:
            raw = value[key]
            try:
                return int(raw)
            except (TypeError, ValueError, OverflowError):
                return raw
    for key in ("doubleValue", "double_value"):
        if key in value:
            raw = value[key]
            try:
                return float(raw)
            except (TypeError, ValueError):
                return raw
    for key in ("boolValue", "bool_value"):
        if key in value:
            return value[key]
    array_value = _first_present(value, "arrayValue", "array_value")
    if isinstance(array_value, dict):
        return [_otel_value(v) for v in _first_present(array_value, "values") or []]
    kvlist_value = _first_present(value, "kvlistValue", "kvlist_value")
    if isinstance(kvlist_value, dict):
        return _otel_attributes_to_dict(_first_present(kvlist_value, "values") or [])
    return value


def _otel_attributes_to_dict(attributes: List[Dict[str, Any]]) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    for attr in attributes:
        key = attr.get("key")
        if not key:
            continue
        value = _first_present(attr, "value")
        result[str(key)] = _otel_value(value)
    return result


def _otel_ns(value: Any) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError, OverflowError):
        return 0


def _metric_int(value: Any) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError, OverflowError):
        return 0


def _metric_float(value: Any) -> float:
    try:
        result = float(value or 0)
    except (TypeError, ValueError, OverflowError):
        return 0.0
    return result if math.isfinite(result) else 0.0


_COPILOT_SPAN_KINDS = {
    "chat": "llm",
    "text_completion": "llm",
    "generate_content": "llm",
    "embeddings": "embedding",
    "execute_tool": "tool",
    "invoke_agent": "agent",
    "create_agent": "agent",
}
_COPILOT_SOURCE_TAG = "source:github-copilot-otel"


def _is_copilot_otlp(resource_attrs: Dict[str, Any], span_attrs: Dict[str, Any]) -> bool:
    return (
        resource_attrs.get("service.name") == "github-copilot-cli"
        or resource_attrs.get("agent.framework") == "github-copilot"
        or any(key.startswith("github.copilot.") for key in span_attrs)
    )


def _copilot_trace_session_id(trace_id: str, span_attributes: List[Dict[str, Any]]) -> str:
    for key in ("gen_ai.conversation.id", "github.copilot.interaction_id"):
        for attributes in span_attributes:
            value = str(attributes.get(key) or "")
            if value:
                return value
    return trace_id


def _copilot_child_span(
    otel_span: Dict[str, Any],
    resource_attrs: Dict[str, Any],
    span_attrs: Dict[str, Any],
    session_id: str,
    root_span_id: str,
) -> Dict[str, Any]:
    trace_id = str(_first_present(otel_span, "traceId", "trace_id") or "")
    span_id = str(_first_present(otel_span, "spanId", "span_id") or "")
    parent_id = str(_first_present(otel_span, "parentSpanId", "parent_span_id") or "") or root_span_id
    start_ns = _otel_ns(_first_present(otel_span, "startTimeUnixNano", "start_time_unix_nano"))
    end_ns = _otel_ns(_first_present(otel_span, "endTimeUnixNano", "end_time_unix_nano"))
    model = str(span_attrs.get("gen_ai.response.model") or span_attrs.get("gen_ai.request.model") or "copilot")
    provider = str(span_attrs.get("gen_ai.provider.name") or "github")
    input_tokens = _metric_int(span_attrs.get("gen_ai.usage.input_tokens"))
    output_tokens = _metric_int(span_attrs.get("gen_ai.usage.output_tokens"))
    cache_write_key = "gen_ai.usage.cache_write.input_tokens"
    if cache_write_key in span_attrs:
        cache_write = _metric_int(span_attrs[cache_write_key])
    else:
        cache_write = _metric_int(span_attrs.get("gen_ai.usage.cache_creation.input_tokens"))
    cache_read = _metric_int(span_attrs.get("gen_ai.usage.cache_read.input_tokens"))
    cost = _metric_float(span_attrs.get("github.copilot.cost"))
    hostname = str(resource_attrs.get("host.name") or "")
    service = str(resource_attrs.get("service.name") or "github-copilot-cli")
    otel_status = _first_present(otel_span, "status") or {}
    status_code = _first_present(otel_status, "code") if isinstance(otel_status, dict) else None
    is_error = status_code in (2, "2", "ERROR", "STATUS_CODE_ERROR")
    error_message = str(_first_present(otel_status, "message") or "") if isinstance(otel_status, dict) else ""
    span_kind = _COPILOT_SPAN_KINDS.get(str(span_attrs.get("gen_ai.operation.name") or ""), "llm")
    meta = {
        "span": {"kind": span_kind},
        "model_name": model,
        "model_provider": provider,
        "input": {"messages": []},
        "output": {"messages": []},
        "metadata": {
            "operation_name": span_attrs.get("gen_ai.operation.name"),
            "finish_reasons": span_attrs.get("gen_ai.response.finish_reasons"),
            "response_id": span_attrs.get("gen_ai.response.id"),
            "server_duration": span_attrs.get("github.copilot.server_duration"),
            "turn_id": span_attrs.get("github.copilot.turn_id"),
            "interaction_id": span_attrs.get("github.copilot.interaction_id"),
        },
    }
    if is_error:
        meta["error"] = {"message": error_message}

    return {
        "span_id": span_id,
        "trace_id": trace_id,
        "parent_id": parent_id,
        "name": str(_first_present(otel_span, "name") or model),
        "status": "error" if is_error else "ok",
        "start_ns": start_ns,
        "duration": max(0, end_ns - start_ns),
        "ml_app": "github-copilot-cli",
        "service": service,
        "env": "local",
        "session_id": session_id,
        "hostname": hostname,
        "tags": [
            "ml_app:github-copilot-cli",
            f"service:{service}",
            "env:local",
            _COPILOT_SOURCE_TAG,
            "language:javascript",
            f"session_id:{session_id}",
            "agent.framework:github-copilot",
            "agent.runtime:cli",
        ],
        "meta": meta,
        "metrics": {
            "input_tokens": input_tokens,
            "output_tokens": output_tokens,
            "total_tokens": input_tokens + output_tokens,
            "cache_read_input_tokens": cache_read,
            "cache_write_input_tokens": cache_write,
            "estimated_total_cost": cost,
        },
    }


def _copilot_root_span(session_id: str, trace_id: str, spans: List[Dict[str, Any]]) -> Dict[str, Any]:
    start_ns = min((span.get("start_ns", 0) for span in spans if span.get("start_ns")), default=0)
    end_ns = max((span.get("start_ns", 0) + span.get("duration", 0) for span in spans), default=start_ns)
    model_names = sorted(
        {span.get("meta", {}).get("model_name") for span in spans if span.get("meta", {}).get("model_name")}
    )

    return {
        "span_id": f"copilot-session-{trace_id}",
        "trace_id": trace_id,
        "parent_id": "undefined",
        "name": "GitHub Copilot CLI session",
        "status": "error" if any(span.get("status") == "error" for span in spans) else "ok",
        "start_ns": start_ns,
        "duration": max(0, end_ns - start_ns),
        "ml_app": "github-copilot-cli",
        "service": "github-copilot-cli",
        "env": "local",
        "session_id": session_id,
        "tags": [
            "ml_app:github-copilot-cli",
            "service:github-copilot-cli",
            "env:local",
            _COPILOT_SOURCE_TAG,
            "language:javascript",
            f"session_id:{session_id}",
            "agent.framework:github-copilot",
            "agent.runtime:cli",
        ],
        "meta": {
            "span": {"kind": "agent"},
            "input": {"value": "GitHub Copilot CLI"},
            "output": {"value": ""},
            "metadata": {"models": model_names},
        },
        "metrics": {},
    }


def _dedupe_copilot_parent_metrics(spans: List[Dict[str, Any]]) -> None:
    spans_by_id = {str(span.get("span_id") or ""): span for span in spans}
    children_by_id: Dict[str, List[str]] = defaultdict(list)
    metrics_by_span_id: Dict[str, Dict[str, Any]] = {}
    for span_id, span in spans_by_id.items():
        parent_id = str(span.get("parent_id") or "")
        if parent_id in spans_by_id:
            children_by_id[parent_id].append(span_id)
        metrics_by_span_id[span_id] = dict(span.get("metrics", {}))

    visited = set()
    visiting = set()

    def has_cycle(span_id: str) -> bool:
        if span_id in visiting:
            return True
        if span_id in visited:
            return False
        visiting.add(span_id)
        cyclic = any(has_cycle(child_id) for child_id in children_by_id.get(span_id, []))
        visiting.remove(span_id)
        visited.add(span_id)
        return cyclic

    if any(has_cycle(span_id) for span_id in spans_by_id):
        return

    # total_tokens is derived from input/output below, so it stays consistent when only one is deduplicated.
    metric_keys = (
        "input_tokens",
        "output_tokens",
        "cache_read_input_tokens",
        "cache_write_input_tokens",
        "estimated_total_cost",
    )
    keys_to_clear: Dict[str, List[str]] = defaultdict(list)
    for key in metric_keys:
        subtree_totals: Dict[str, Any] = {}

        def subtree_total(span_id: str) -> Any:
            if span_id in subtree_totals:
                return subtree_totals[span_id]
            own_value = metrics_by_span_id.get(span_id, {}).get(key, 0)
            descendant_total = sum(subtree_total(child_id) for child_id in children_by_id.get(span_id, []))
            if own_value and _same_metric_value(key, own_value, descendant_total):
                keys_to_clear[span_id].append(key)
                total = descendant_total
            else:
                total = own_value + descendant_total
            subtree_totals[span_id] = total
            return total

        for span_id in spans_by_id:
            subtree_total(span_id)

    for span_id, keys in keys_to_clear.items():
        for key in keys:
            spans_by_id[span_id].get("metrics", {})[key] = 0
    for span in spans_by_id.values():
        metrics = span.get("metrics", {})
        metrics["total_tokens"] = metrics.get("input_tokens", 0) + metrics.get("output_tokens", 0)


def _same_metric_value(key: str, own_value: Any, descendant_total: Any) -> bool:
    if key == "estimated_total_cost":
        # Costs are summed as floats, so 0.1 + 0.2 must still match a parent cost of 0.3.
        return math.isclose(own_value, descendant_total, rel_tol=1e-9, abs_tol=1e-12)
    return bool(own_value == descendant_total)


def extract_copilot_spans_from_otlp_traces(payload: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Convert GitHub Copilot OTLP GenAI spans into LLMObs UI spans."""
    raw_spans_by_trace: Dict[str, Dict[str, Tuple[Dict[str, Any], Dict[str, Any], Dict[str, Any]]]] = defaultdict(dict)
    resource_spans = _first_present(payload, "resourceSpans", "resource_spans") or []
    for resource_span in resource_spans:
        resource = _first_present(resource_span, "resource") or {}
        resource_attrs = _otel_attributes_to_dict(_first_present(resource, "attributes") or [])
        scope_spans = _first_present(resource_span, "scopeSpans", "scope_spans") or []
        for scope_span in scope_spans:
            for otel_span in _first_present(scope_span, "spans") or []:
                span_attrs = _otel_attributes_to_dict(_first_present(otel_span, "attributes") or [])
                if not _is_copilot_otlp(resource_attrs, span_attrs):
                    continue
                trace_id = str(_first_present(otel_span, "traceId", "trace_id") or "")
                span_id = str(_first_present(otel_span, "spanId", "span_id") or "")
                if not trace_id or not span_id:
                    continue
                raw_spans_by_trace[trace_id][span_id] = (otel_span, resource_attrs, span_attrs)

    spans: List[Dict[str, Any]] = []
    for trace_id, raw_spans_by_id in raw_spans_by_trace.items():
        raw_spans = list(raw_spans_by_id.values())
        session_id = _copilot_trace_session_id(trace_id, [item[2] for item in raw_spans])
        root_span_id = f"copilot-session-{trace_id}"
        child_spans = [
            _copilot_child_span(otel_span, resource_attrs, span_attrs, session_id, root_span_id)
            for otel_span, resource_attrs, span_attrs in raw_spans
        ]
        _dedupe_copilot_parent_metrics(child_spans)
        root_span = _copilot_root_span(session_id, trace_id, child_spans)
        root_id = root_span["span_id"]
        child_ids = {span.get("span_id") for span in child_spans}
        for span in child_spans:
            if span.get("parent_id") not in child_ids:
                span["parent_id"] = root_id
        spans.append(root_span)
        spans.extend(child_spans)
    return spans


def remap_sdk_span_to_ui_format(span: Dict[str, Any], event_ml_app: str = "") -> Dict[str, Any]:
    """Remap span from SDK format to UI-expected format (extract ml_app, service, env, session_id from tags)."""
    tags = span.get("tags", [])
    extracted = extract_fields_from_tags(tags)

    ml_app = extracted.get("ml_app") or event_ml_app or span.get("ml_app") or "lapdog"
    span["ml_app"] = ml_app

    if "service" not in span or not span["service"]:
        span["service"] = extracted.get("service", "")
    if "env" not in span or not span["env"]:
        span["env"] = extracted.get("env", "")

    # session_id: prefer top-level field, fall back to tag extraction
    if "session_id" not in span or not span["session_id"]:
        span["session_id"] = extracted.get("session_id", "")

    # hostname: prefer top-level field, fall back to tag extraction
    if "hostname" not in span or not span["hostname"]:
        span["hostname"] = extracted.get("hostname", "")

    span_kind = _resolve_span_kind(span)

    if "meta" not in span:
        span["meta"] = {}
    if "span" not in span["meta"]:
        span["meta"]["span"] = {}
    span["meta"]["span"]["kind"] = span_kind
    span["_ui_kind"] = span_kind
    span["_ui_ml_app"] = ml_app

    return span


def extract_fields_from_tags(tags: List[str]) -> Dict[str, str]:
    """Extract ml_app, service, env, session_id, etc. from tags array."""
    result = {}
    fields_to_extract = ["ml_app", "service", "env", "version", "source", "language", "session_id", "hostname"]
    for tag in tags:
        if not isinstance(tag, str) or ":" not in tag:
            continue
        key, value = tag.split(":", 1)
        if key in fields_to_extract:
            result[key] = value
    return result


DURATION_MULTIPLIERS = {
    "ns": 1,
    "us": 1_000,
    "μs": 1_000,
    "ms": 1_000_000,
    "s": 1_000_000_000,
    "m": 60_000_000_000,
    "h": 3_600_000_000_000,
}


def parse_duration_to_nanoseconds(duration_str: str) -> Optional[float]:
    """Parse duration string (e.g., '5.5s', '100ms') to nanoseconds."""
    duration_str = duration_str.strip()
    match = re.match(r"^([0-9]*\.?[0-9]+)(ns|μs|us|ms|s|m|h)$", duration_str, re.IGNORECASE)

    if not match:
        try:
            return float(duration_str)
        except ValueError:
            return None

    value = float(match.group(1))
    unit = match.group(2).lower()
    return value * DURATION_MULTIPLIERS.get(unit, 1)


# ============================================================================
# Span Matcher Helper - Provides methods for AST evaluation
# ============================================================================


class SpanMatcher:
    """Helper class for AST query evaluation against spans."""

    def get_field_value(self, span: Dict[str, Any], field: str) -> Optional[Any]:
        """Get a field value from a span (facet/attribute)."""
        return get_span_field_value(span, field)

    def get_tag_value(self, span: Dict[str, Any], field: str) -> Optional[str]:
        """Get a tag value from a span."""
        for tag in span.get("tags", []):
            if isinstance(tag, str) and tag.startswith(f"{field}:"):
                return tag.split(":", 1)[1]
        return None

    def field_exists(self, span: Dict[str, Any], field: str) -> bool:
        """Check if a field exists in the span."""
        value = self.get_field_value(span, field)
        if value is not None:
            return True
        # Also check tags
        return self.get_tag_value(span, field) is not None

    def match_wildcard(self, value: str, pattern: str) -> bool:
        """Match wildcard pattern (supports * and ?, case-sensitive by default)."""
        return llmobs_query_parser.match_wildcard(value, pattern, case_sensitive=True)

    def text_search(self, span: Dict[str, Any], text: str) -> bool:
        """Check if span matches free text search."""
        return text_search_span(span, text)


# Global span matcher instance
_span_matcher = SpanMatcher()


def parse_filter_query(query: str) -> Dict[str, Any]:
    """Parse filter query string into AST and text search.

    Returns a dict with:
        - "ast": QueryNode AST for structured queries (supports AND/OR/NOT)
        - "text_search": Free text search string (remaining unmatched text)
        - "filters": Legacy filter list (empty for backward compatibility)

    Supports full Datadog query syntax:
        - Boolean operators: AND, OR, NOT
        - Parentheses grouping: (expr1 OR expr2) AND expr3
        - Attributes: @field:value
        - Tags: field:value
        - Ranges: @field:[min TO max]
        - Comparisons: @field:>value, @field:>=value, etc.
        - Wildcards: * (zero or more), ? (exactly one char)
        - Existence: _exists_:field, _missing_:field
        - IN operator: @field IN [val1, val2, val3]
    """
    result: Dict[str, Any] = {"ast": None, "filters": [], "text_search": "", "has_query": False}
    if not query:
        return result

    result["has_query"] = bool(query.strip())

    # Parse query into AST using new parser
    ast = llmobs_query_parser.parse_query_to_ast(query, duration_parser=parse_duration_to_nanoseconds)
    result["ast"] = ast

    # Text search is no longer extracted - all structured queries go through AST
    # For backward compatibility, text_search remains empty
    result["text_search"] = ""

    return result


def match_wildcard(value: str, pattern: str, case_sensitive: bool = True) -> bool:
    """Match value against pattern with wildcard support.

    Supports:
    - * : matches zero or more characters
    - ? : matches exactly one character

    Args:
        value: The value to match
        pattern: The pattern with wildcards
        case_sensitive: Whether matching is case-sensitive (default: True)

    Examples:
        >>> match_wildcard("gpt-4", "gpt*")
        True
        >>> match_wildcard("user1", "user?")
        True
    """
    return llmobs_query_parser.match_wildcard(value, pattern, case_sensitive=case_sensitive)


def apply_filters(spans: List[Dict[str, Any]], parsed_query: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Apply filter conditions to spans using AST evaluation.

    Args:
        spans: List of spans to filter
        parsed_query: Parsed query dict with "ast" and "text_search" keys

    Returns:
        Filtered list of spans matching the query
    """
    ast = parsed_query.get("ast")
    text_search = parsed_query.get("text_search", "").lower()

    # Legacy support: if no AST but has filters list, use old method
    filters = parsed_query.get("filters", [])
    if not ast and filters:
        return _apply_filters_legacy(spans, filters, text_search)

    # If no query at all, return all spans; if a query was given but produced no AST, return none
    if not ast and not text_search:
        return [] if parsed_query.get("has_query") else spans

    # Filter using AST evaluation
    filtered = []
    for span in spans:
        # Evaluate AST against span
        if ast and not ast.evaluate(span, _span_matcher):
            continue

        # Apply text search if present
        if text_search and not text_search_span(span, text_search):
            continue

        filtered.append(span)

    return filtered


def _apply_filters_legacy(
    spans: List[Dict[str, Any]], filters: List[Dict[str, Any]], text_search: str
) -> List[Dict[str, Any]]:
    """Legacy filter application for backward compatibility."""
    filtered = []
    for span in spans:
        if not _span_matches_filters(span, filters):
            continue
        if text_search and not text_search_span(span, text_search):
            continue
        filtered.append(span)
    return filtered


def _span_matches_filters(span: Dict[str, Any], filters: List[Dict[str, Any]]) -> bool:
    """Check if span matches all filters."""
    for f in filters:
        field = f["field"]
        operator = f.get("operator")
        span_value = get_span_field_value(span, field)

        if operator == "range":
            if span_value is None:
                return False
            try:
                num = float(span_value)
                if f.get("min") is not None and num < f["min"]:
                    return False
                if f.get("max") is not None and num > f["max"]:
                    return False
            except (ValueError, TypeError):
                return False

        elif operator in ("gte", "lte", "gt", "lt"):
            if span_value is None or f.get("value") is None:
                return False
            try:
                num, cmp = float(span_value), f["value"]
                if operator == "gte" and num < cmp:
                    return False
                if operator == "lte" and num > cmp:
                    return False
                if operator == "gt" and num <= cmp:
                    return False
                if operator == "lt" and num >= cmp:
                    return False
            except (ValueError, TypeError):
                return False

        else:
            value = f.get("value")
            if value is None or value == "*":
                continue
            if span_value is None:
                return False
            if not match_wildcard(str(span_value), str(value)):
                return False

    return True


def span_search_texts(span: Dict[str, Any]) -> Iterator[str]:
    """Yield the lower-cased text free-text search matches: name, input/output values and messages, tags."""
    yield str(span.get("name", "")).lower()
    meta = span.get("meta") or {}
    for key in ("input", "output"):
        data = meta.get(key) or {}
        if not isinstance(data, dict):
            continue
        yield str(data.get("value", "")).lower()
        for msg in data.get("messages") or []:
            if isinstance(msg, dict):
                yield str(msg.get("content", "")).lower()
    for tag in span.get("tags", []):
        if isinstance(tag, str):
            yield tag.lower()


def text_search_span(span: Dict[str, Any], search_text: str) -> bool:
    """Check if span matches free text search (name, input, output, tags)."""
    s = search_text.lower()
    return any(s in text for text in span_search_texts(span))


def compute_children_ids(spans: List[Dict[str, Any]]) -> Dict[str, List[str]]:
    """Compute children_ids from parent_id relationships."""
    children_map: Dict[str, List[str]] = {span.get("span_id", ""): [] for span in spans if span.get("span_id")}

    for span in spans:
        span_id = span.get("span_id", "")
        parent_id = span.get("parent_id", "")
        if parent_id and parent_id != "undefined":
            if parent_id not in children_map:
                children_map[parent_id] = []
            children_map[parent_id].append(span_id)

    return children_map


def children_ids_by_trace(spans: List[Dict[str, Any]]) -> Dict[str, Dict[str, List[str]]]:
    """Compute children_ids per trace, so IDs only link spans within the same trace."""
    spans_by_trace: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for span in spans:
        spans_by_trace[span.get("trace_id", "")].append(span)
    return {trace_id: compute_children_ids(trace_spans) for trace_id, trace_spans in spans_by_trace.items()}


def get_span_field_value(span: Dict[str, Any], field: str) -> Optional[Any]:
    """Get field value from span (handles nested paths like meta.span.kind)."""
    # Direct top-level fields
    direct_fields = {
        "ml_app": lambda s: s.get("ml_app", s.get("_ui_ml_app")),
        "event_type": lambda s: "span",
        "parent_id": lambda s: (
            "undefined" if not s.get("parent_id") or s.get("parent_id") in ("0", "") else str(s["parent_id"])
        ),
        "status": lambda s: s.get("status", "ok"),
        "name": lambda s: s.get("name"),
        "trace_id": lambda s: s.get("trace_id"),
        "span_id": lambda s: s.get("span_id"),
        "service": lambda s: s.get("service"),
        "env": lambda s: s.get("env"),
        "duration": lambda s: s.get("duration", 0),
        "session_id": lambda s: s.get("session_id", ""),
        "hostname": lambda s: s.get("hostname", ""),
        # Span timestamp in milliseconds. The LLMObs UI treats the
        # `timestamp` facet as ms since epoch, but span payloads store
        # `start_ns` in nanoseconds — convert here so downstream
        # aggregations (min/max/earliest/latest on `timestamp`) match
        # production semantics.
        "timestamp": lambda s: (s["start_ns"] / 1_000_000 if isinstance(s.get("start_ns"), (int, float)) else None),
    }
    if field in direct_fields:
        return direct_fields[field](span)

    meta = span.get("meta", {})

    # Model fields with fallback to SDK format
    if field == "meta.model_name":
        return meta.get("model_name") or meta.get("metadata", {}).get("model_name")
    if field == "meta.model_provider":
        return meta.get("model_provider") or meta.get("metadata", {}).get("model_provider")

    # Nested fields with dot notation
    if field.startswith("meta.") or field.startswith("metrics."):
        parts = field.split(".")
        value = span.get(parts[0], {})
        for part in parts[1:]:
            if isinstance(value, dict):
                value = value.get(part)
            else:
                return None
        return value

    # Check in tags
    for tag in span.get("tags", []):
        if isinstance(tag, str) and tag.startswith(f"{field}:"):
            return tag.split(":", 1)[1]

    return None


def _tags_to_dict(tags: List[str]) -> Dict[str, Any]:
    """Convert tags array to dict, handling multiple values per key."""
    tag_obj: Dict[str, Any] = {}
    for tag in tags:
        if isinstance(tag, str) and ":" in tag:
            k, v = tag.split(":", 1)
            if k in tag_obj:
                if isinstance(tag_obj[k], list):
                    tag_obj[k].append(v)
                else:
                    tag_obj[k] = [tag_obj[k], v]
            else:
                tag_obj[k] = v
    return tag_obj


def count_failed_evaluations(span: Dict[str, Any]) -> int:
    """Count the span's evaluations assessed as ``fail``."""
    evaluation = span.get("evaluation") or {}
    if not isinstance(evaluation, dict):
        return 0
    return sum(1 for metric in evaluation.values() if isinstance(metric, dict) and metric.get("assessment") == "fail")


def _counts_toward_trace_usage(span: Dict[str, Any]) -> bool:
    """Whether a span's usage metrics belong in the @trace.* token and cost rollups.

    Only LLM spans count, because parent spans usually repeat their children's
    usage. Copilot conversion already zeroes usage a parent repeats, so any usage
    left on a Copilot agent or tool span is its own and still counts.
    """
    if span.get("meta", {}).get("span", {}).get("kind") == "llm":
        return True
    return _COPILOT_SOURCE_TAG in (span.get("tags") or [])


def _build_trace_aggregates(
    all_spans: List[Dict[str, Any]],
) -> Dict[str, Dict[str, Any]]:
    """Pre-compute @trace.* aggregates grouped by trace_id.

    Mirrors what the production llm-obs-query-rewriter computes via Trino SQL.
    Add new @trace.* metrics here to extend coverage for the static app.
    """
    by_trace: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for span in all_spans:
        by_trace[span.get("trace_id", "")].append(span)

    result: Dict[str, Dict[str, Any]] = {}
    for tid, trace_spans in by_trace.items():
        llm_spans = [span for span in trace_spans if _counts_toward_trace_usage(span)]
        num_evaluations_failed = sum(count_failed_evaluations(span) for span in trace_spans)
        number_of_errors = sum(1 for span in trace_spans if span.get("status") == "error")
        result[tid] = {
            "num_evaluations_failed": num_evaluations_failed,
            "number_of_errors": number_of_errors,
            "input_tokens": sum(span.get("metrics", {}).get("input_tokens", 0) for span in llm_spans),
            "output_tokens": sum(span.get("metrics", {}).get("output_tokens", 0) for span in llm_spans),
            "total_tokens": sum(span.get("metrics", {}).get("total_tokens", 0) for span in llm_spans),
            "estimated_total_cost": sum(span.get("metrics", {}).get("estimated_total_cost", 0) for span in llm_spans),
        }
    return result


_LLMOBS_SCALAR_DATA_SOURCES = {"llm_observability", "llm_observability_stream"}


def _resolve_field_value(
    span: Dict[str, Any],
    field: Optional[str],
    trace_aggregates: Optional[Dict[str, Dict[str, Any]]] = None,
) -> Optional[Any]:
    """Resolve a facet path, with trace-level rollup support.

    ``@trace.*`` paths are served from pre-computed per-trace aggregates
    (mirrors what the production query rewriter does via Trino). All other
    paths fall back to ``get_span_field_value``.
    """
    if not field:
        return None
    stripped = field.lstrip("@")
    if stripped.startswith("trace.") and trace_aggregates is not None:
        agg = trace_aggregates.get(span.get("trace_id", ""))
        if not agg:
            return None
        return agg.get(stripped[len("trace.") :])
    return get_span_field_value(span, stripped)


def _filter_spans_by_time_ms(
    spans: List[Dict[str, Any]],
    from_ms: Optional[Any],
    to_ms: Optional[Any],
) -> List[Dict[str, Any]]:
    """Filter spans by ``start_ns`` using millisecond bounds from the UI.

    Either bound may be ``None``/missing, in which case that side of the
    window is open. Values that don't parse as numbers are ignored.
    """

    def _to_ns(value: Any) -> Optional[int]:
        try:
            return int(float(value)) * 1_000_000
        except (TypeError, ValueError):
            return None

    lo = _to_ns(from_ms)
    hi = _to_ns(to_ms)
    if lo is None and hi is None:
        return spans
    out = []
    for s in spans:
        start = s.get("start_ns", 0) or 0
        if lo is not None and start < lo:
            continue
        if hi is not None and start > hi:
            continue
        out.append(s)
    return out


def _coerce_float(value: Any) -> Optional[float]:
    if value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


# A metric's distinct values, and its numeric values, in a group: what a distinct count and a percentile are computed
# from. Lapdog's merged search asks for them alongside those statistics, to compute them over the values from memory
# and from the Self-hosted server together.
DISTINCT_VALUES_AGGREGATION = "__lapdog_distinct_values"
NUMERIC_VALUES_AGGREGATION = "__lapdog_numeric_values"


def distinct_text(value: Any) -> str:
    """Spell a distinct value as the Self-hosted server does, so values from both sides compare equal."""
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return str(value)


def quantile_of(values: List[float], aggregation: str) -> float:
    """Return the ``median`` or ``pcNN`` (nearest rank) of ``values``, as both span backends compute it."""
    if not values:
        return 0.0
    if aggregation == "median":
        return float(statistics.median(values))
    try:
        pct = int(aggregation[2:])
    except ValueError:
        return 0.0
    vs = sorted(values)
    # Nearest-rank percentile — simple and good enough for tests.
    idx = max(0, min(len(vs) - 1, int(round((pct / 100.0) * (len(vs) - 1)))))
    return vs[idx]


def _scalar_compute(
    spans: List[Dict[str, Any]],
    aggregation: str,
    metric_field: Optional[str],
    trace_aggregates: Optional[Dict[str, Dict[str, Any]]] = None,
) -> Any:
    """Compute a single scalar value for a list of spans.

    Supported aggregations: ``count``, ``cardinality``, ``sum``, ``avg``,
    ``min``, ``max``, ``median``, ``pc75``/``pc90``/``pc95``/``pc99``,
    ``latest``, ``earliest``. Unknown aggregations return ``0.0``. The
    hidden ``DISTINCT_VALUES_AGGREGATION`` and ``NUMERIC_VALUES_AGGREGATION``
    return a list of values instead.

    When ``metric_field`` is a ``@trace.*`` path, spans are deduplicated by
    ``trace_id`` before aggregation so trace-rollup metrics aren't
    multi-counted.
    """
    agg = (aggregation or "count").lower()

    if agg == "count":
        return float(len(spans))

    if not metric_field:
        return 0.0
    field = metric_field.lstrip("@")
    is_trace_field = field.startswith("trace.")

    # Trace-level rollups are one value per trace; dedupe before aggregating.
    source_spans: List[Dict[str, Any]] = spans
    if is_trace_field:
        seen_traces: set = set()  # type: ignore[type-arg]
        deduped: List[Dict[str, Any]] = []
        for s in spans:
            tid = s.get("trace_id", "")
            if tid in seen_traces:
                continue
            seen_traces.add(tid)
            deduped.append(s)
        source_spans = deduped

    if agg in ("cardinality", DISTINCT_VALUES_AGGREGATION):
        seen = set()
        for s in source_spans:
            v = _resolve_field_value(s, field, trace_aggregates)
            if v is not None:
                seen.add(v)
        if agg == DISTINCT_VALUES_AGGREGATION:
            return sorted({distinct_text(v) for v in seen})
        return float(len(seen))

    if agg in ("latest", "earliest"):
        if not source_spans:
            return 0.0
        # get_llmobs_spans sorts desc by start_ns; first = latest, last = earliest.
        pick = source_spans[0] if agg == "latest" else source_spans[-1]
        return _coerce_float(_resolve_field_value(pick, field, trace_aggregates)) or 0.0

    values: List[float] = []
    for s in source_spans:
        fv = _coerce_float(_resolve_field_value(s, field, trace_aggregates))
        if fv is not None:
            values.append(fv)

    if agg == NUMERIC_VALUES_AGGREGATION:
        return values
    if not values:
        return 0.0
    if agg == "sum":
        return sum(values)
    if agg == "avg":
        return sum(values) / len(values)
    if agg == "min":
        return min(values)
    if agg == "max":
        return max(values)
    if agg == "median" or agg.startswith("pc"):
        return quantile_of(values, agg)
    return 0.0


def _query_compute_spec(query: Dict[str, Any]) -> Dict[str, Any]:
    """Normalise the compute portion of a scalar query.

    Handles both the dashboard-style ``{aggregator, metric}`` shape and the
    logs/LLMObs ``{compute: {aggregation, metric}}`` shape.
    """
    if isinstance(query.get("compute"), dict):
        c = query["compute"]
        return {
            "aggregation": c.get("aggregation") or c.get("aggregator") or "count",
            "metric": c.get("metric"),
        }
    return {
        "aggregation": query.get("aggregator") or query.get("aggregation") or "count",
        "metric": query.get("metric"),
    }


def _query_group_by_fields(query: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Normalise group_by entries into ``{field, limit, sort}`` dicts."""
    result: List[Dict[str, Any]] = []
    for gb in query.get("group_by") or []:
        if not isinstance(gb, dict):
            continue
        raw_field = gb.get("facet") or gb.get("field") or ""
        if isinstance(raw_field, dict):
            raw_field = raw_field.get("id") or raw_field.get("name") or ""
        if not raw_field:
            continue
        sort_cfg = gb.get("sort") or {}
        result.append(
            {
                "name": raw_field,
                "field": raw_field.lstrip("@"),
                "limit": gb.get("limit", 50),
                "sort_order": sort_cfg.get("order", "desc") if isinstance(sort_cfg, dict) else "desc",
                "sort_aggregation": sort_cfg.get("aggregation") if isinstance(sort_cfg, dict) else None,
            }
        )
    return result


def _query_column_name(query: Dict[str, Any]) -> str:
    spec = _query_compute_spec(query)
    name = query.get("name")
    if name:
        return str(name)
    agg = str(spec["aggregation"])
    metric = spec["metric"]
    return f"{agg}({metric})" if metric else agg


def _scalar_response_columns(
    queries: List[Dict[str, Any]],
    formulas: List[Dict[str, Any]],
    group_defs: List[Dict[str, Any]],
    group_keys: List[Tuple[str, ...]],
    per_query_values: List[List[Any]],
) -> List[Dict[str, Any]]:
    """Lay out a scalar_response's ``columns`` from computed values.

    ``group_keys`` are the rows in order (one empty key when ungrouped) and
    ``per_query_values[i]`` holds query ``i``'s value for each row. Emits a
    group column per dimension, then a number column per formula (a formula
    references a query ``name``; unknown references read 0) or, without
    formulas, per query.
    """
    columns: List[Dict[str, Any]] = [
        {"name": gd["name"], "type": "group", "meta": None, "values": [[k[i]] for k in group_keys]}
        for i, gd in enumerate(group_defs)
    ]
    if formulas:
        name_to_idx = {str(q.get("name") or f"query{i + 1}"): i for i, q in enumerate(queries)}
        for f in formulas:
            ref = str(f.get("formula") or "")
            idx = name_to_idx.get(ref)
            vals = per_query_values[idx] if idx is not None else [0.0 for _ in group_keys]
            columns.append(
                {"name": str(f.get("alias") or ref), "type": "number", "meta": {"unit": None}, "values": vals}
            )
    else:
        for qi, q in enumerate(queries):
            columns.append(
                {
                    "name": _query_column_name(q),
                    "type": "number",
                    "meta": {"unit": None},
                    "values": per_query_values[qi],
                }
            )
    return columns


def _build_scalar_columns(
    spans: List[Dict[str, Any]],
    queries: List[Dict[str, Any]],
    formulas: List[Dict[str, Any]],
    trace_aggregates: Optional[Dict[str, Dict[str, Any]]] = None,
) -> List[Dict[str, Any]]:
    """Build the ``columns`` array for a single scalar_response.

    Only the first query drives group_by dimensions and row order; additional
    queries reuse those groups (null-filled if missing). Formulas are
    supported as direct references to a query ``name`` (no arithmetic yet).
    """
    if not queries:
        return []

    # Partition queries into LLMObs-backed and unsupported (still emit a column).
    supported_spans_by_query: List[List[Dict[str, Any]]] = []
    for q in queries:
        if (q.get("data_source") or "").lower() in _LLMOBS_SCALAR_DATA_SOURCES:
            query_str = (q.get("search") or {}).get("query") if isinstance(q.get("search"), dict) else None
            if query_str:
                supported_spans_by_query.append(apply_filters(spans, parse_filter_query(query_str)))
            else:
                supported_spans_by_query.append(list(spans))
        else:
            supported_spans_by_query.append([])

    def _compute(spans_: List[Dict[str, Any]], spec: Dict[str, Any]) -> Any:
        return _scalar_compute(spans_, spec["aggregation"], spec["metric"], trace_aggregates)

    # Group-by based on the first query's dimensions.
    group_defs = _query_group_by_fields(queries[0])

    if not group_defs:
        # No grouping: one row, one value per query.
        values = [_compute(supported_spans_by_query[i], _query_compute_spec(q)) for i, q in enumerate(queries)]
        return _scalar_response_columns(queries, formulas, group_defs, [()], [[val] for val in values])

    # Grouped: bucket the first query's spans, then compute per-group values.
    first_spans = supported_spans_by_query[0]

    def _group_key(span: Dict[str, Any]) -> tuple:  # type: ignore[type-arg]
        return tuple(str(_resolve_field_value(span, gd["field"], trace_aggregates) or "") for gd in group_defs)

    buckets: Dict[tuple, List[Dict[str, Any]]] = {}  # type: ignore[type-arg]
    order: List[tuple] = []  # type: ignore[type-arg]
    for s in first_spans:
        k = _group_key(s)
        if k not in buckets:
            buckets[k] = []
            order.append(k)
        buckets[k].append(s)

    # Sort by first query's compute (descending by default) so the biggest groups win.
    primary_spec = _query_compute_spec(queries[0])
    primary_values = {k: _compute(buckets[k], primary_spec) for k in order}
    sort_order = group_defs[0]["sort_order"]
    order.sort(key=lambda k: primary_values[k], reverse=(sort_order == "desc"))

    # Apply the first dimension's limit (Datadog applies per-dimension limits;
    # for v1 we just cap total rows at the minimum configured limit).
    row_limit = min((gd["limit"] for gd in group_defs if isinstance(gd.get("limit"), int)), default=50)
    order = order[:row_limit]

    # For non-first queries, re-bucket their (independently-filtered) spans by
    # the same group key so the rows line up.
    per_query_values: List[List[Any]] = []
    for qi, q in enumerate(queries):
        spec = _query_compute_spec(q)
        if qi == 0:
            per_query_values.append([primary_values[k] for k in order])
            continue
        qbuckets: Dict[tuple, List[Dict[str, Any]]] = {k: [] for k in order}  # type: ignore[type-arg]
        for s in supported_spans_by_query[qi]:
            k = _group_key(s)
            if k in qbuckets:
                qbuckets[k].append(s)
        per_query_values.append([_compute(qbuckets[k], spec) for k in order])

    return _scalar_response_columns(queries, formulas, group_defs, order, per_query_values)


def build_event_platform_list_response(
    spans: List[Dict[str, Any]],
    request_id: str,
    limit: int = 100,
    all_spans: Optional[List[Dict[str, Any]]] = None,
    paging: Optional[Dict[str, str]] = None,
    hit_count: Optional[int] = None,
    children_by_trace: Optional[Dict[str, Dict[str, List[str]]]] = None,
    trace_aggregates: Optional[Dict[str, Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Build Event Platform list response from spans.

    A backend that doesn't hold every span in memory passes ``children_by_trace``
    and ``trace_aggregates`` precomputed; otherwise they're derived from ``all_spans``.
    """
    _all_spans = all_spans if all_spans is not None else spans
    if trace_aggregates is None:
        trace_aggregates = _build_trace_aggregates(_all_spans)
    if children_by_trace is None:
        children_by_trace = children_ids_by_trace(_all_spans)
    events = []

    for span in spans[:limit]:
        meta = span.get("meta", {})
        metrics = span.get("metrics", {})
        span_id = span.get("span_id", str(uuid.uuid4()))
        trace_id = span.get("trace_id", "")
        session_id = span.get("session_id", "")
        status = span.get("status", "ok")
        name = span.get("name", "")
        duration = span.get("duration", 0)
        start_ns = span.get("start_ns", monotonic_wall_ns())
        tags = span.get("tags", [])
        span_kind = _resolve_span_kind(span)
        ml_app = span.get("ml_app", span.get("_ui_ml_app", "unknown"))
        service = span.get("service", "")
        env = span.get("env", "")
        children_ids = children_by_trace.get(trace_id, {}).get(span_id, [])
        span_links = span.get("span_links", [])
        tag_obj = _tags_to_dict(tags)
        # Ensure session_id is always in the tag dict for the web-ui
        if session_id and "session_id" not in tag_obj:
            tag_obj["session_id"] = session_id

        event_id = span_id
        timestamp_ms = start_ns // 1_000_000
        timestamp_iso = datetime.utcfromtimestamp(timestamp_ms / 1000).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"

        # Get model metadata
        model_metadata = meta.get("metadata", {})
        model_name = model_metadata.get("model_name", meta.get("model_name", ""))
        model_provider = model_metadata.get("model_provider", meta.get("model_provider", ""))

        # Compute start and end timestamps in milliseconds
        end_ns = start_ns + duration
        start_ms = start_ns // 1_000_000
        end_ms = end_ns // 1_000_000

        # Build the custom object (this is where the actual span data lives)
        # The UI accesses this via getMlObsAttrs(event) which returns event.custom
        custom_data = {
            "_dd": {
                "apm_trace_id": trace_id,
                "ootb_status": "success" if status == "ok" else "error",
                "stage": "processed",
                "document_version": 3,
            },
            "duration": duration,
            "start": start_ms,
            "end": end_ms,
            "event_type": "span",
            "kind": span_kind,  # Also at top level for easier access
            "meta": {
                "span": {
                    "kind": span_kind,
                },
                "kind": span_kind,  # Also directly in meta
                "input": meta.get("input", {}),
                "output": meta.get("output", {}),
                "error": meta.get("error") if status == "error" else None,
                "metadata": meta.get("metadata", {}),
                "model_name": model_name,
                "model_provider": model_provider,
            },
            "metrics": {
                "input_tokens": metrics.get("input_tokens", 0),
                "output_tokens": metrics.get("output_tokens", 0),
                "total_tokens": metrics.get("total_tokens", 0),
                "cache_read_input_tokens": metrics.get("cache_read_input_tokens", 0),
                "cache_write_input_tokens": metrics.get("cache_write_input_tokens", 0),
                "non_cached_input_tokens": metrics.get("non_cached_input_tokens", 0),
                "estimated_input_cost": metrics.get("estimated_input_cost", 0),
                "estimated_output_cost": metrics.get("estimated_output_cost", 0),
                "estimated_total_cost": metrics.get("estimated_total_cost", 0),
            },
            "ml_app": ml_app,
            "name": name,
            "resource": name,  # Usually same as name
            "parent_id": span.get("parent_id", "undefined"),
            "children_ids": children_ids,  # Computed from parent relationships
            "span_links": span_links,  # From SDK for agentic execution graph
            "session_id": session_id,
            "span_id": span_id,
            "start_ns": start_ns,
            "status": status,
            "error": 1 if status == "error" else 0,
            "tags": tags,
            "trace_id": trace_id,
            "service": service,
            "env": env,
            "trace": {
                **trace_aggregates.get(trace_id, {}),
            },
            "evaluation": span.get("evaluation", {}),
            "evaluations": span.get("evaluations", {}),
            "evaluation_assessments": span.get("evaluation_assessments", {}),
        }

        # Build columns array [status, ?, ?, ml_app, service, ?, ?, duration]
        columns = [
            status,
            None,
            None,
            ml_app,
            service,
            None,
            None,
            duration,
        ]

        events.append(
            {
                "columns": columns,
                "datadog.index": "llmobs",
                "event": {
                    "custom": custom_data,
                    "discovery_timestamp": timestamp_ms,
                    "env": env,
                    "id": event_id,
                    "parent_id": span.get("parent_id", "undefined"),
                    "service": service,
                    "source": "integration",
                    "span_id": span_id,
                    "status": "info",
                    "tag": tag_obj,
                    "tags": tags,
                    "tiebreaker": hash(span_id) % 2147483647,
                    "timestamp": timestamp_iso,
                    "trace_id": trace_id,
                    "version": "",
                },
                "event_id": event_id,
                "id": event_id,
            }
        )

    result: Dict[str, Any] = {
        "events": events,
        "count": len(events),
    }
    if paging:
        result["paging"] = paging

    return {
        "elapsed": 23,
        "hitCount": hit_count if hit_count is not None else len(events),
        "requestId": request_id,
        "result": result,
        "status": "done",
        "type": "status",
    }


def _decode_list_cursor(value: str) -> Tuple[int, str, str, int]:
    """Decode and validate an opaque list paging cursor."""
    try:
        parts = json.loads(base64.urlsafe_b64decode(value.encode("ascii")).decode("utf-8"))
        if (
            not isinstance(parts, list)
            or len(parts) != 4
            or type(parts[0]) is not int
            or not isinstance(parts[1], str)
            or not isinstance(parts[2], str)
            or type(parts[3]) is not int
            or parts[3] < 0
        ):
            raise ValueError
        return parts[0], parts[1], parts[2], parts[3]
    except (ValueError, UnicodeError, binascii.Error) as exc:
        raise ValueError("Invalid list paging cursor") from exc


def _list_page(
    spans: List[Dict[str, Any]], limit: int, paging: Optional[Dict[str, Any]], sort_order: str
) -> Tuple[List[Dict[str, Any]], Optional[Dict[str, str]]]:
    """Page spans by a stable time, trace, and span order.

    The cursor is opaque to web-ui. An occurrence number distinguishes spans
    with identical time and IDs, such as repeated intake payloads.
    """
    occurrences: Dict[Tuple[int, str, str], int] = defaultdict(int)
    ordered = []
    for span in spans:
        identity = (int(span.get("start_ns", 0)), str(span.get("trace_id", "")), str(span.get("span_id", "")))
        occurrence = occurrences[identity]
        occurrences[identity] += 1
        ordered.append(((*identity, occurrence), span))
    ordered.sort(key=lambda item: item[0], reverse=sort_order != "asc")

    if paging is not None and not isinstance(paging, dict):
        raise ValueError("Invalid list paging cursor")
    if paging:
        after = paging.get("after")
        from_cursor = paging.get("from")
        if after and from_cursor:
            raise ValueError("List paging accepts either after or from")
        cursor = after or from_cursor
        if cursor:
            if not isinstance(cursor, str):
                raise ValueError("Invalid list paging cursor")
            key = _decode_list_cursor(cursor)
            if sort_order == "asc":
                ordered = [item for item in ordered if item[0] > key or (from_cursor and item[0] == key)]
            else:
                ordered = [item for item in ordered if item[0] < key or (from_cursor and item[0] == key)]

    page = ordered[:limit]
    next_paging = None
    if page and len(ordered) > limit:
        encoded = base64.urlsafe_b64encode(json.dumps(page[-1][0], separators=(",", ":")).encode()).decode()
        next_paging = {"after": encoded}
    return [span for _, span in page], next_paging


def extract_span_updates(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Extract partial span updates from LLMObs update payloads.

    Unlike ``extract_spans_from_events`` this doesn't remap: a partial update
    must only carry the fields it sets, or defaults like ``ml_app: lapdog`` and
    empty ``service``/``session_id`` would overwrite the stored span.
    """
    updates = []
    for event in events:
        event_tags = event.get("tags", [])
        for span in event.get("spans", []):
            if "tags" in span and event_tags:
                span["tags"] = list(set(span["tags"] + event_tags))
            updates.append(span)
    return updates


def merge_span_update(update: Dict[str, Any], existing: Dict[str, Any]) -> None:
    """Merge a partial update into a stored span, then re-derive the UI fields it affects."""
    _deep_merge(update, existing)
    if "_ui_kind" in existing:
        remap_sdk_span_to_ui_format(existing, existing.get("ml_app", ""))


def merge_priced_span_update(update: Dict[str, Any], existing: Dict[str, Any], locally_priced: bool) -> bool:
    """Merge an update and re-price the span; return whether its cost is now lapdog's estimate.

    A previous local estimate is dropped first so new token counts re-price the span,
    and costs the update supplies replace any estimate.
    """
    if locally_priced:
        for key in COST_METRIC_KEYS:
            existing.get("metrics", {}).pop(key, None)
    merge_span_update(update, existing)
    if any(key in (update.get("metrics") or {}) for key in COST_METRIC_KEYS):
        return False
    return estimate_span_cost(existing) or locally_priced


def build_fetch_one_response(found_span: Dict[str, Any], event_id: str) -> Dict[str, Any]:
    """Build the fetch_one response body for a single span."""
    meta = found_span.get("meta", {})
    metrics = found_span.get("metrics", {})
    span_id = found_span.get("span_id", str(uuid.uuid4()))
    trace_id = found_span.get("trace_id", "")
    session_id = found_span.get("session_id", "")
    status = found_span.get("status", "ok")
    name = found_span.get("name", "")
    duration = found_span.get("duration", 0)
    start_ns = found_span.get("start_ns", monotonic_wall_ns())
    tags = found_span.get("tags", [])
    span_kind = _resolve_span_kind(found_span)
    ml_app = found_span.get("ml_app", found_span.get("_ui_ml_app", "unknown"))
    service = found_span.get("service", "")
    env = found_span.get("env", "")

    tag_obj = {}
    for tag in tags:
        if isinstance(tag, str) and ":" in tag:
            k, v = tag.split(":", 1)
            tag_obj[k] = v
    # Ensure session_id is always in the tag dict for the web-ui
    if session_id and "session_id" not in tag_obj:
        tag_obj["session_id"] = session_id

    timestamp_ms = start_ns // 1_000_000
    timestamp_iso = datetime.utcfromtimestamp(timestamp_ms / 1000).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"

    model_metadata = meta.get("metadata", {})
    model_name = model_metadata.get("model_name", meta.get("model_name", ""))
    model_provider = model_metadata.get("model_provider", meta.get("model_provider", ""))

    custom_data = {
        "_dd": {
            "apm_trace_id": trace_id,
            "ootb_status": "success" if status == "ok" else "error",
            "stage": "processed",
            "document_version": 3,
        },
        "duration": duration,
        "event_type": "span",
        "kind": span_kind,
        "meta": {
            "span": {"kind": span_kind},
            "kind": span_kind,
            "input": meta.get("input", {}),
            "output": meta.get("output", {}),
            "error": meta.get("error") if status == "error" else None,
            "metadata": meta.get("metadata", {}),
            "model_name": model_name,
            "model_provider": model_provider,
        },
        "metrics": {
            "input_tokens": metrics.get("input_tokens", 0),
            "output_tokens": metrics.get("output_tokens", 0),
            "total_tokens": metrics.get("total_tokens", 0),
            "cache_read_input_tokens": metrics.get("cache_read_input_tokens", 0),
            "cache_write_input_tokens": metrics.get("cache_write_input_tokens", 0),
            "non_cached_input_tokens": metrics.get("non_cached_input_tokens", 0),
        },
        "ml_app": ml_app,
        "name": name,
        "parent_id": found_span.get("parent_id", "undefined"),
        "session_id": session_id,
        "span_id": span_id,
        "start_ns": start_ns,
        "status": status,
        "tags": tags,
        "trace_id": trace_id,
    }

    return {
        "type": "status",
        "requestId": str(uuid.uuid4()),
        "status": "done",
        "elapsed": 21,
        "hitCount": 1,
        "result": {
            "trace_id": trace_id,
            "span_id": span_id,
            "custom": custom_data,
            "trace_id_low": trace_id,
            "source": "integration",
            "tiebreaker": hash(span_id) % 2147483647,
            "env": env,
            "version": "",
            "discovery_timestamp": timestamp_ms,
            "tags": tags,
            "event_id": event_id,
            "service": service,
            "parent_id": found_span.get("parent_id", "undefined"),
            "datadog.index": "llmobs",
            "id": event_id,
            "tag": tag_obj,
            "timestamp": timestamp_iso,
            "status": "info",
        },
    }


def build_trace_response(trace_spans: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Build the trace endpoint response body. ``trace_spans`` is sorted desc by start_ns."""
    children_map = compute_children_ids(trace_spans)
    spans_dict = {}
    root_id = None

    for span in trace_spans:
        span_id = span.get("span_id", "")
        session_id = span.get("session_id", "")
        meta = span.get("meta", {})
        metrics = span.get("metrics", {})
        tags = span.get("tags", [])
        span_kind = _resolve_span_kind(span)
        ml_app = span.get("ml_app", span.get("_ui_ml_app", "unknown"))
        service = span.get("service", "")
        children_ids = children_map.get(span_id, [])
        span_links = span.get("span_links", [])

        parent_id = span.get("parent_id", "undefined")
        if not root_id and (not parent_id or parent_id == "undefined"):
            root_id = span_id

        model_metadata = meta.get("metadata", {})
        model_name = model_metadata.get("model_name", meta.get("model_name", ""))
        model_provider = model_metadata.get("model_provider", meta.get("model_provider", ""))

        start_ns = span.get("start_ns", 0)
        duration_ns = span.get("duration", 0)

        spans_dict[span_id] = {
            "trace_id": span.get("trace_id", ""),
            "span_id": span_id,
            "session_id": session_id,
            "parent_id": parent_id,
            "children_ids": children_ids,
            "span_links": span_links,
            "name": span.get("name", ""),
            "resource": span.get("name", ""),
            "tags": tags,
            "status": span.get("status", "ok"),
            "error": 1 if span.get("status") == "error" else 0,
            "start": start_ns // 1_000_000,
            "end": (start_ns + duration_ns) // 1_000_000,
            "duration": duration_ns,
            "service": service,
            "env": span.get("env", ""),
            "ml_app": ml_app,
            "kind": span_kind,
            "meta": {
                "ml_app": ml_app,
                "kind": span_kind,
                "span": {"kind": span_kind},
                "error": meta.get("error", {}),
                "input": meta.get("input", {}),
                "output": meta.get("output", {}),
                "expected_output": {},
                "metadata": meta.get("metadata", {}),
                "model_name": model_name,
                "model_provider": model_provider,
            },
            "metrics": metrics,
            "evaluation": span.get("evaluation", {}),
            "evaluations": span.get("evaluations", {}),
            "evaluation_assessments": span.get("evaluation_assessments", {}),
            "_dd": {"apm_trace_id": span.get("trace_id", "")},
        }

    if not root_id and spans_dict:
        root_id = list(spans_dict.keys())[0]

    return {
        "data": {
            "id": str(uuid.uuid4()),
            "type": "trace",
            "attributes": {
                "root_id": root_id,
                "spans": spans_dict,
                "trace_state": {"Error": "", "warnings": None, "convention_violations": {}},
            },
        },
    }


# ``(start_ns, end_ns)``, both inclusive: the query window a request asked for.
TimeWindow = Tuple[int, int]

_RELATIVE_TIME_RE = re.compile(r"^now(?:-(\d+)([smhdw]))?(?:/[smhdw])?$")
_TIME_UNIT_MS = {"s": 1000, "m": 60_000, "h": 3_600_000, "d": 86_400_000, "w": 604_800_000}


def _parse_time_point(value: Any, now_ms: int) -> Optional[int]:
    """Parse an Event Platform time bound (epoch ms, or ``now``/``now-900s``) to epoch ms."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return int(value)
    if isinstance(value, str):
        text = value.strip()
        if text.lstrip("-").isdigit():
            return int(text)
        match = _RELATIVE_TIME_RE.match(text)
        if match:
            amount, unit = match.groups()
            return now_ms - (int(amount) * _TIME_UNIT_MS[unit] if amount else 0)
    return None


def parse_time_window(time_cfg: Any, now_ms: Optional[int] = None) -> Optional[TimeWindow]:
    """Turn a request's ``time: {from, to}`` into a span ``start_ns`` window; None means no window."""
    if not isinstance(time_cfg, dict):
        return None
    now = int(time.time() * 1000) if now_ms is None else now_ms
    start = _parse_time_point(time_cfg.get("from"), now)
    if start is None:
        return None
    end = _parse_time_point(time_cfg.get("to"), now)
    if end is None:
        end = now
    return start * 1_000_000, end * 1_000_000 + 999_999


class ListResult(NamedTuple):
    """One page of spans plus the per-trace context the list response needs."""

    spans: List[Dict[str, Any]]
    next_paging: Optional[Dict[str, str]]
    hit_count: int
    children_by_trace: Dict[str, Dict[str, List[str]]]
    trace_aggregates: Dict[str, Dict[str, Any]]


class AggregateRequest(NamedTuple):
    """A parsed ``aggregate`` request body (only the first groupBy is honoured)."""

    query: str
    group_by_field: Optional[str]
    limit: int
    sort_order: str
    compute: List[Dict[str, Any]]
    seen_groups: List[str]
    time_window: Optional[TimeWindow] = None


class AggregateResult(NamedTuple):
    groups: List[Tuple[str, Dict[str, Any]]]
    has_more: bool
    # Each group's sort time (latest span for desc, earliest for asc), so merged results keep their order.
    order_ns: Dict[str, int] = {}
    # Each group's earliest and latest span times, so earliest/latest values merge correctly across backends.
    span_range_ns: Dict[str, Tuple[int, int]] = {}


class ListParams(NamedTuple):
    """A parsed ``list`` request body."""

    query: str
    limit: int
    paging: Optional[Any]
    sort_order: str
    time_window: Optional[TimeWindow]


def parse_list_params(body: Any) -> ListParams:
    """Parse a ``{"list": {...}}`` request body; raise ``ValueError`` if it's invalid."""
    list_params = body.get("list", {}) if isinstance(body, dict) else {}
    limit = list_params.get("limit", 100)
    if type(limit) is not int or limit < 0:
        raise ValueError("Invalid list limit")
    query_str = list_params.get("search", {}).get("query", "")
    # Sort order defaults to descending by start_ns.
    sorts = list_params.get("sorts") or [list_params.get("sort", {})]
    sort_value = next((sort.get("time") for sort in sorts if isinstance(sort, dict) and "time" in sort), None)
    time_sort: Dict[str, Any] = sort_value if isinstance(sort_value, dict) else {}
    return ListParams(
        query_str,
        limit,
        list_params.get("paging"),
        time_sort.get("order", "desc"),
        parse_time_window(list_params.get("time")),
    )


class SpanBackend(Protocol):
    """Where the Event Platform API gets its answers.

    Handlers parse requests and shape responses; a backend answers the data
    questions. ``InMemorySpanBackend`` scans spans held by the test agent;
    ``lapdog.self_host`` provides a ClickHouse-backed implementation.
    """

    async def list_spans(
        self,
        query: str,
        limit: int,
        paging: Optional[Any],
        sort_order: str,
        time_window: Optional[TimeWindow] = None,
    ) -> ListResult:
        """Return one page of matching spans; raise ``ValueError`` for an invalid paging cursor."""

    async def aggregate(self, request: AggregateRequest) -> AggregateResult:
        """Group matching spans by one field and compute per-group metrics."""

    async def fetch_one(self, event_id: str) -> Optional[Dict[str, Any]]:
        """Return the span with this ID, else the newest span, else None."""

    async def trace_spans(self, trace_id: str, span_id_filter: str) -> List[Dict[str, Any]]:
        """Return a trace's spans, newest first, with the same fallbacks as the trace endpoint."""

    async def facet_values(
        self, field: str, query: str, limit: int, term_search: str, time_window: Optional[TimeWindow] = None
    ) -> List[Tuple[str, int]]:
        """Return ``(value, count)`` pairs for a facet, most common first."""

    async def facet_range(
        self, field: str, query: str, time_window: Optional[TimeWindow] = None
    ) -> Tuple[float, float]:
        """Return the min and max numeric value of a facet."""

    async def scalar_columns(
        self, queries: List[Dict[str, Any]], formulas: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        """Return the ``columns`` of a scalar query response."""


def _filtered(
    spans: List[Dict[str, Any]], query: str, time_window: Optional[TimeWindow] = None
) -> List[Dict[str, Any]]:
    if time_window is not None:
        start_ns, end_ns = time_window
        spans = [s for s in spans if start_ns <= int(s.get("start_ns", 0) or 0) <= end_ns]
    return apply_filters(spans, parse_filter_query(query)) if query else spans


# How many numeric values a metric has in a group: what an average divides by. Lapdog's merged search asks for
# it alongside an average, to weight averages from memory and from the Self-hosted server.
VALUE_COUNT_AGGREGATION = "__lapdog_value_count"


def _aggregate_group_metrics(
    group_spans: List[Dict[str, Any]],
    compute_list: List[Dict[str, Any]],
    trace_aggregates: Optional[Dict[str, Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Compute one aggregate group's metrics. ``group_spans`` is sorted desc by start_ns."""
    latest_span = group_spans[0]
    earliest_span = group_spans[-1]
    metrics: Dict[str, Any] = {}
    for compute_item in compute_list:
        if "total" in compute_item:
            cfg = compute_item["total"]
            output = cfg.get("output", "")
            aggregation = cfg.get("aggregation", "")
            metric_field = cfg.get("metric", "").lstrip("@")
            if aggregation == "count":
                metrics[output] = len(group_spans)
            elif aggregation == "earliest":
                _val = _resolve_field_value(earliest_span, metric_field, trace_aggregates)
                metrics[output] = "" if _val is None else str(_val)
            elif aggregation == "latest":
                _val = _resolve_field_value(latest_span, metric_field, trace_aggregates)
                metrics[output] = "" if _val is None else str(_val)
            elif aggregation in ("min", "max", "sum", "avg", VALUE_COUNT_AGGREGATION):
                numeric_values = []
                value_spans = group_spans
                if metric_field.startswith("trace."):
                    # Trace rollups are one value per trace; count each trace once.
                    unique_traces: Dict[str, Dict[str, Any]] = {}
                    for span in group_spans:
                        unique_traces.setdefault(str(span.get("trace_id") or ""), span)
                    value_spans = list(unique_traces.values())
                for s in value_spans:
                    v = _resolve_field_value(s, metric_field, trace_aggregates)
                    try:
                        if v is None or v == "":
                            continue
                        numeric_values.append(float(v))
                    except (TypeError, ValueError):
                        continue
                if not numeric_values:
                    metrics[output] = 0
                elif aggregation == "min":
                    metrics[output] = min(numeric_values)
                elif aggregation == "max":
                    metrics[output] = max(numeric_values)
                elif aggregation == "sum":
                    metrics[output] = sum(numeric_values)
                elif aggregation == "avg":
                    metrics[output] = sum(numeric_values) / len(numeric_values)
                else:
                    metrics[output] = len(numeric_values)
        elif "list" in compute_item:
            cfg = compute_item["list"]
            output = cfg.get("output", "")
            columns = cfg.get("columns", [])
            sort_order = _list_compute_sort_order(cfg)
            sorted_spans = group_spans if sort_order == "desc" else list(reversed(group_spans))
            rows = []
            for s in sorted_spans:
                row = [str(_resolve_field_value(s, col.lstrip("@"), trace_aggregates) or "") for col in columns]
                rows.append(row)
            metrics[output] = rows
    return metrics


def _list_compute_sort_order(cfg: Dict[str, Any]) -> str:
    sort_cfg = cfg.get("sort", {})
    return str(sort_cfg.get("time", {}).get("order", "desc")) if isinstance(sort_cfg, dict) else "desc"


class InMemorySpanBackend:
    """Answers queries by scanning the spans held in the test agent's memory."""

    def __init__(self, agent: "Agent"):
        self.agent = agent
        self._locally_priced_spans: Set[int] = set()
        self._claude_hooks_api: Optional["ClaudeHooksAPI"] = None
        # Copilot spans are rebuilt from OTLP on every read, so accepted updates are replayed onto them.
        self._copilot_span_updates: Dict[str, List[Dict[str, Any]]] = {}
        self._copilot_span_ids: Set[int] = set()

    def get_llmobs_spans(self, token: Optional[str] = None) -> List[Dict[str, Any]]:
        """Get all LLMObs spans from stored requests."""
        requests = self.agent._requests_by_session(token) if token else self.agent._requests
        all_spans: List[Dict[str, Any]] = []
        copilot_resource_spans: List[Dict[str, Any]] = []

        for req in requests:
            if req.path in ("/evp_proxy/v2/api/v2/llmobs", "/evp_proxy/v4/api/v2/llmobs"):
                try:
                    data = self.agent._request_data(req)
                    content_type = req.content_type or ""
                    spans = req.get(_DECODED_SPANS_KEY)
                    decoded = spans is None
                    if spans is None:
                        events = decode_llmobs_payload(data, content_type)
                        spans = extract_spans_from_events(events)
                        req[_DECODED_SPANS_KEY] = spans
                    for span in spans:
                        if estimate_span_cost(span):
                            self._locally_priced_spans.add(id(span))
                    all_spans.extend(spans)
                    if decoded:
                        self.agent.add_request_bytes(req, sum(estimate_size(span) for span in spans))
                except Exception as e:
                    log.warning(f"Failed to extract spans from request: {e}")
            elif req.path == "/v1/traces":
                try:
                    traces_data = self.agent._decode_v1_traces_otlp(req)
                    copilot_resource_spans.extend(_first_present(traces_data, "resourceSpans", "resource_spans") or [])
                except Exception as e:
                    log.warning(f"Failed to extract Copilot spans from OTLP request: {e}")

        copilot_spans = (
            extract_copilot_spans_from_otlp_traces({"resourceSpans": copilot_resource_spans})
            if copilot_resource_spans
            else []
        )
        self._replay_copilot_span_updates(copilot_spans, prune=token is None)
        all_spans.extend(copilot_spans)

        if self._claude_hooks_api:
            all_spans.extend(self._claude_hooks_api._assembled_spans)

        all_spans.sort(key=lambda s: s.get("start_ns", 0), reverse=True)
        return all_spans

    def _replay_copilot_span_updates(self, copilot_spans: List[Dict[str, Any]], prune: bool) -> None:
        self._copilot_span_ids = {id(span) for span in copilot_spans}
        if prune:
            live_ids = {str(span.get("span_id")) for span in copilot_spans}
            for span_id in list(self._copilot_span_updates):
                if span_id not in live_ids:
                    del self._copilot_span_updates[span_id]
        for span in copilot_spans:
            locally_priced = False
            for update in self._copilot_span_updates.get(str(span.get("span_id")), []):
                locally_priced = merge_priced_span_update(copy.deepcopy(update), span, locally_priced)

    def forget_requests(self, requests: List[Any]) -> None:
        """Release bookkeeping for decoded spans of requests the agent evicted."""
        for req in requests:
            for span in req.get(_DECODED_SPANS_KEY) or []:
                self._locally_priced_spans.discard(id(span))

    def update_spans(self, update_data: bytes, content_type: str) -> int:
        """Update existing spans by span_id. Accepts same payload format as creation."""
        events = decode_llmobs_payload(update_data, content_type)
        update_span_list = extract_span_updates(events)

        # Build index of all existing spans (stored requests + hooks assembled)
        all_spans = self.get_llmobs_spans()
        span_index = {s.get("span_id"): s for s in all_spans}

        updated = 0
        for update in update_span_list:
            sid = update.get("span_id")
            existing = span_index.get(sid)
            if existing:
                if id(existing) in self._copilot_span_ids:
                    # Applied on the next read, which rebuilds Copilot spans from OTLP.
                    self._copilot_span_updates.setdefault(str(sid), []).append(update)
                    updated += 1
                    continue
                if merge_priced_span_update(update, existing, id(existing) in self._locally_priced_spans):
                    self._locally_priced_spans.add(id(existing))
                else:
                    self._locally_priced_spans.discard(id(existing))
                updated += 1
        return updated

    async def list_spans(
        self,
        query: str,
        limit: int,
        paging: Optional[Any],
        sort_order: str,
        time_window: Optional[TimeWindow] = None,
    ) -> ListResult:
        all_spans = self.get_llmobs_spans()
        spans = _filtered(all_spans, query, time_window)
        page_spans, next_paging = _list_page(spans, limit, paging, sort_order)
        return ListResult(
            spans=page_spans,
            next_paging=next_paging,
            hit_count=len(spans),
            children_by_trace=children_ids_by_trace(all_spans),
            trace_aggregates=_build_trace_aggregates(all_spans),
        )

    async def aggregate(self, request: AggregateRequest) -> AggregateResult:
        all_spans = self.get_llmobs_spans()
        trace_aggregates = _build_trace_aggregates(all_spans)
        spans = _filtered(all_spans, request.query, request.time_window)

        # Group spans (spans are already sorted desc by start_ns)
        groups: Dict[str, List[Dict[str, Any]]] = {}
        group_order: List[str] = []
        for span in spans:
            field = request.group_by_field
            key = str(_resolve_field_value(span, field, trace_aggregates) or "") if field else ""
            if key not in groups:
                groups[key] = []
                group_order.append(key)
            groups[key].append(span)

        # Sort group keys by min timestamp (spans sorted desc, so last span = earliest)
        if request.sort_order == "desc":
            group_order.sort(key=lambda k: groups[k][0].get("start_ns", 0), reverse=True)
        else:
            group_order.sort(key=lambda k: groups[k][-1].get("start_ns", 0))

        seen_group_keys = set(request.seen_groups)
        group_order = [key for key in group_order if key not in seen_group_keys]
        has_more = len(group_order) > request.limit
        group_order = group_order[: request.limit]
        edge = 0 if request.sort_order == "desc" else -1
        return AggregateResult(
            groups=[
                (key, _aggregate_group_metrics(groups[key], request.compute, trace_aggregates)) for key in group_order
            ],
            has_more=has_more,
            order_ns={key: int(groups[key][edge].get("start_ns", 0) or 0) for key in group_order},
            span_range_ns={
                key: (int(groups[key][-1].get("start_ns", 0) or 0), int(groups[key][0].get("start_ns", 0) or 0))
                for key in group_order
            },
        )

    async def fetch_one(self, event_id: str) -> Optional[Dict[str, Any]]:
        spans = self.get_llmobs_spans()
        for span in spans:
            span_id = span.get("span_id", "")
            if span_id == event_id or event_id.endswith(span_id):
                return span
        return spans[0] if spans else None

    async def trace_spans(self, trace_id: str, span_id_filter: str) -> List[Dict[str, Any]]:
        all_spans = self.get_llmobs_spans()
        trace_spans = [s for s in all_spans if s.get("trace_id") == trace_id]
        if not trace_spans and span_id_filter:
            trace_spans = [s for s in all_spans if s.get("span_id") == span_id_filter]
        if not trace_spans and all_spans:
            trace_spans = [all_spans[0]]
        return trace_spans

    async def facet_values(
        self, field: str, query: str, limit: int, term_search: str, time_window: Optional[TimeWindow] = None
    ) -> List[Tuple[str, int]]:
        value_counts: Dict[str, int] = {}
        for span in _filtered(self.get_llmobs_spans(), query, time_window):
            value = get_span_field_value(span, field)
            if value is not None:
                value_str = str(value)
                value_counts[value_str] = value_counts.get(value_str, 0) + 1

        # Sort by count descending and limit, then apply the term search
        sorted_values = sorted(value_counts.items(), key=lambda x: -x[1])[:limit]
        if term_search:
            term_lower = term_search.lower()
            sorted_values = [(v, c) for v, c in sorted_values if term_lower in v.lower()][:limit]
        return sorted_values

    async def facet_range(
        self, field: str, query: str, time_window: Optional[TimeWindow] = None
    ) -> Tuple[float, float]:
        values = []
        for span in _filtered(self.get_llmobs_spans(), query, time_window):
            value = get_span_field_value(span, field)
            if value is not None:
                try:
                    values.append(float(value))
                except (ValueError, TypeError):
                    pass
        return (min(values), max(values)) if values else (0, 0)

    async def scalar_columns(
        self, queries: List[Dict[str, Any]], formulas: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        all_spans = self.get_llmobs_spans()
        # Pre-compute @trace.* rollups once over the unscoped span set. The UI
        # sums/avgs these values per trace (a trace’s rollup is identical
        # regardless of time window), so computing once is correct and cheaper.
        trace_aggregates = _build_trace_aggregates(all_spans)
        return _build_scalar_columns(all_spans, queries, formulas, trace_aggregates=trace_aggregates)


class LLMObsEventPlatformAPI:
    """Handler for Event Platform API requests."""

    def __init__(self, agent: Optional["Agent"] = None, backend: Optional[SpanBackend] = None):
        if backend is None:
            if agent is None:
                raise ValueError("LLMObsEventPlatformAPI needs an agent or a backend")
            backend = InMemorySpanBackend(agent)
        self.agent = agent
        self.backend: SpanBackend = backend
        self._query_results: Dict[str, Dict[str, Any]] = {}

    @property
    def _memory(self) -> InMemorySpanBackend:
        if not isinstance(self.backend, InMemorySpanBackend):
            raise TypeError("this operation needs the in-memory span backend")
        return self.backend

    @property
    def _locally_priced_spans(self) -> Set[int]:
        return self._memory._locally_priced_spans

    @property
    def _claude_hooks_api(self) -> Optional["ClaudeHooksAPI"]:
        return self._memory._claude_hooks_api

    def set_claude_hooks_api(self, api: "ClaudeHooksAPI") -> None:
        """Wire up the Claude hooks API so its spans appear in LLMObs queries."""
        self._memory._claude_hooks_api = api

    def get_llmobs_spans(self, token: Optional[str] = None) -> List[Dict[str, Any]]:
        return self._memory.get_llmobs_spans(token)

    def forget_requests(self, requests: List[Any]) -> None:
        self._memory.forget_requests(requests)

    def update_spans(self, update_data: bytes, content_type: str) -> int:
        return self._memory.update_spans(update_data, content_type)

    async def handle_llmobs_update(self, request: Request) -> web.Response:
        """Handle POST /evp_proxy/v2/api/v2/llmobs/update — update existing spans."""
        data = await request.read()
        content_type = request.content_type or ""
        updated = self.update_spans(data, content_type)
        return web.json_response({"updated": updated})

    async def handle_logs_analytics_list(self, request: Request) -> web.Response:
        """Handle POST /api/unstable/llm-obs-query-rewriter/list endpoint."""
        try:
            # Only require type=llmobs for the query-rewriter endpoint
            if "/llm-obs-query-rewriter/" in request.path:
                query_type = request.query.get("type", "")
                if query_type != "llmobs":
                    return web.json_response({"error": "Only llmobs queries are supported"}, status=400)

            try:
                params = parse_list_params(await request.json())
                page = await self.backend.list_spans(
                    params.query, params.limit, params.paging, params.sort_order, time_window=params.time_window
                )
            except ValueError as exc:
                return web.json_response({"error": str(exc)}, status=400)

            request_id = str(uuid.uuid4())
            response = build_event_platform_list_response(
                page.spans,
                request_id,
                params.limit,
                paging=page.next_paging,
                hit_count=page.hit_count,
                children_by_trace=page.children_by_trace,
                trace_aggregates=page.trace_aggregates,
            )
            self._query_results[request_id] = response

            return web.json_response(response)
        except Exception as e:
            log.error(f"Error handling llm-obs list: {e}")
            return web.json_response({"error": str(e)}, status=500)

    async def handle_logs_analytics_get(self, request: Request) -> web.Response:
        """Handle GET /api/unstable/llm-obs-query-rewriter/list/{requestId} endpoint."""
        try:
            request_id = request.match_info.get("request_id", "")
            if request_id in self._query_results:
                return web.json_response(self._query_results[request_id])
            return web.Response(status=410)  # Gone
        except Exception as e:
            log.error(f"Error handling llm-obs get: {e}")
            return web.json_response({"error": str(e)}, status=500)

    async def handle_aggregate(self, request: Request) -> web.Response:
        """Handle POST /api/unstable/llm-obs-query-rewriter/aggregate endpoint."""
        try:
            body = await request.json()
            agg_params = body.get("aggregate", {})
            query_str = agg_params.get("search", {}).get("query", "")
            group_by_list = agg_params.get("groupBy", [])
            compute_list = agg_params.get("compute", [])

            # Determine groupBy field (support one group-by field)
            group_by_field: Optional[str] = None
            group_by_output: Optional[str] = None
            group_by_limit = 50
            group_by_sort_order = "desc"
            if group_by_list:
                field_cfg = group_by_list[0].get("field", {})
                raw_field = field_cfg.get("id", "")
                group_by_output = field_cfg.get("output", raw_field)
                group_by_field = raw_field.lstrip("@")
                group_by_limit = field_cfg.get("limit", 50)
                sort_cfg = field_cfg.get("sort", {})
                metric_sort = sort_cfg.get("metric", {})
                group_by_sort_order = metric_sort.get("order", "desc")

            paging = agg_params.get("paging") or {}
            if not isinstance(paging, dict):
                return web.json_response({"error": "Invalid aggregate paging cursor"}, status=400)
            after = paging.get("after") or {}
            if not isinstance(after, dict):
                return web.json_response({"error": "Invalid aggregate paging cursor"}, status=400)
            seen_groups = after.get(group_by_output, []) if group_by_output else []
            if not isinstance(seen_groups, list) or any(not isinstance(key, str) for key in seen_groups):
                return web.json_response({"error": "Invalid aggregate paging cursor"}, status=400)

            agg = await self.backend.aggregate(
                AggregateRequest(
                    query=query_str,
                    group_by_field=group_by_field,
                    limit=group_by_limit,
                    sort_order=group_by_sort_order,
                    compute=compute_list,
                    seen_groups=seen_groups,
                    time_window=parse_time_window(agg_params.get("time")),
                )
            )

            values = []
            for key, metrics in agg.groups:
                by_val: Any = key
                try:
                    by_val = int(key)
                except (ValueError, TypeError):
                    pass
                value: Dict[str, Any] = {"by": {group_by_output or group_by_field or "": by_val}, "metrics": metrics}
                if key in agg.order_ns:
                    value["_order_ns"] = agg.order_ns[key]
                if key in agg.span_range_ns:
                    value["_earliest_ns"], value["_latest_ns"] = agg.span_range_ns[key]
                values.append(value)

            result: Dict[str, Any] = {"values": values}
            if agg.has_more and group_by_output:
                result["paging"] = {"after": {group_by_output: [*seen_groups, *(key for key, _ in agg.groups)]}}

            response = {
                "elapsed": 50,
                "requestId": str(uuid.uuid4()),
                "result": result,
                "status": "done",
                "type": "aggregate",
            }
            return web.json_response(response)
        except Exception as e:
            log.error(f"Error handling aggregate: {e}")
            return web.json_response({"error": str(e)}, status=500)

    async def handle_fetch_one(self, request: Request) -> web.Response:
        """Handle POST /api/unstable/llm-obs-query-rewriter/fetch_one endpoint."""
        try:
            body = await request.json()
            event_id = body.get("eventId", "") or body.get("fetch_one", {}).get("id", "")
            found_span = await self.backend.fetch_one(event_id)
            if not found_span:
                return web.json_response({"error": "Span not found"}, status=404)
            return web.json_response(build_fetch_one_response(found_span, event_id))
        except Exception as e:
            log.error(f"Error handling fetch_one: {e}")
            return web.json_response({"error": str(e)}, status=500)

    async def handle_trace(self, request: Request) -> web.Response:
        """Handle GET /api/ui/llm-obs/v1/trace/{trace_id} endpoint."""
        try:
            trace_id = request.match_info.get("trace_id", "")
            span_id_filter = request.query.get("filter[span_id]", "")
            trace_spans = await self.backend.trace_spans(trace_id, span_id_filter)
            if not trace_spans:
                return web.json_response({"error": "Trace not found"}, status=404)
            return web.json_response(build_trace_response(trace_spans))
        except Exception as e:
            log.error(f"Error handling trace: {e}")
            return web.json_response({"error": str(e)}, status=500)

    async def handle_facets_list(self, request: Request) -> web.Response:
        """Handle GET /api/ui/event-platform/llmobs/facets endpoint (stub)."""
        return web.json_response({"facets": {"llmobs": []}})

    async def handle_facet_info(self, request: Request) -> web.Response:
        """Handle POST /api/unstable/llm-obs-query-rewriter/facet_info endpoint.

        Returns facet values with counts for the specified facet path.
        Supports optional search/filter query to compute values from filtered spans.
        """
        try:
            body = await request.json()
            log.debug(f"facet_info request: {json.dumps(body, indent=2)[:500]}")

            facet_info = body.get("facet_info", {})
            facet_path = facet_info.get("path", "")
            limit = facet_info.get("limit", 10)
            term_search = facet_info.get("termSearch", {}).get("query", "")
            search_query = facet_info.get("search", {}).get("query", "")

            sorted_values = await self.backend.facet_values(
                facet_path.lstrip("@"),
                search_query,
                limit,
                term_search,
                time_window=parse_time_window(facet_info.get("time")),
            )
            fields = [{"field": value, "value": count} for value, count in sorted_values]

            response = {
                "elapsed": 10,
                "requestId": str(uuid.uuid4()),
                "result": {"fields": fields, "status": "done"},
                "status": "done",
            }

            log.debug(f"facet_info response for {facet_path}: {len(fields)} values")
            return web.json_response(response)

        except Exception as e:
            log.error(f"Error handling facet info: {e}")
            return web.json_response({"error": str(e)}, status=500)

    async def handle_facet_range_info(self, request: Request) -> web.Response:
        """Handle POST /api/unstable/llm-obs-query-rewriter/facet_range_info endpoint.

        Returns min/max values for range facets like duration, tokens, cost.
        Supports optional search/filter query to compute range from filtered spans.
        """
        try:
            body = await request.json()
            log.debug(f"facet_range_info request: {json.dumps(body, indent=2)[:500]}")

            facet_range_info = body.get("facet_range_info", {})
            facet_path = facet_range_info.get("path", "")
            search_query = facet_range_info.get("search", {}).get("query", "")

            lo, hi = await self.backend.facet_range(
                facet_path.lstrip("@"), search_query, time_window=parse_time_window(facet_range_info.get("time"))
            )

            response = {
                "elapsed": 10,
                "requestId": str(uuid.uuid4()),
                "result": {"min": lo, "max": hi, "status": "done"},
                "status": "done",
            }

            log.debug(f"facet_range_info response for {facet_path}: min={lo}, max={hi}")
            return web.json_response(response)

        except Exception as e:
            log.error(f"Error handling facet range info: {e}")
            return web.json_response({"error": str(e)}, status=500)

    async def handle_query_scalar(self, request: Request) -> web.Response:
        """Handle POST /api/ui/query/scalar endpoint.

        Implements a subset of the Datadog formulas-and-functions scalar API
        against the LLMObs spans in the backend.

        Supports ``data_source`` values ``llm_observability`` and
        ``llm_observability_stream``; unknown data sources return a single
        zero-valued number column so tiles render "no data" instead of erroring.
        """
        try:
            body = await request.json()
        except Exception:
            body = {}

        requests = body.get("data") if isinstance(body, dict) else None
        if not requests:
            # Preserve legacy empty-in / empty-out behaviour.
            return web.json_response(
                {
                    "data": [
                        {
                            "type": "scalar_response",
                            "attributes": {"columns": []},
                        }
                    ],
                }
            )

        out: List[Dict[str, Any]] = []
        for req in requests:
            if not isinstance(req, dict):
                out.append({"type": "scalar_response", "attributes": {"columns": []}})
                continue
            attrs = req.get("attributes") or {}
            queries = attrs.get("queries") or []
            # Intentionally ignore the request's ``from``/``to`` window. Scalar
            # queries compute per-session and per-trace cost and tokens for rows
            # the list/aggregate endpoints already found inside the user's
            # window; a narrower metric window would make those values come
            # back empty for sessions that started before it.
            columns = await self.backend.scalar_columns(queries, attrs.get("formulas") or [])
            out.append(
                {
                    "type": "scalar_response",
                    "attributes": {"columns": columns},
                }
            )

        return web.json_response({"data": out})

    def get_routes(self) -> List[web.RouteDef]:
        """Return the routes for this API (all handlers wrapped with CORS support)."""
        return [
            # LLM Obs query rewriter endpoints
            web.route("*", "/api/unstable/llm-obs-query-rewriter/list", with_cors(self.handle_logs_analytics_list)),
            web.route(
                "*", "/api/unstable/llm-obs-query-rewriter/list/{request_id}", with_cors(self.handle_logs_analytics_get)
            ),
            web.route("*", "/api/unstable/llm-obs-query-rewriter/aggregate", with_cors(self.handle_aggregate)),
            web.route("*", "/api/unstable/llm-obs-query-rewriter/fetch_one", with_cors(self.handle_fetch_one)),
            web.route("*", "/api/unstable/llm-obs-query-rewriter/facet_info", with_cors(self.handle_facet_info)),
            web.route(
                "*", "/api/unstable/llm-obs-query-rewriter/facet_range_info", with_cors(self.handle_facet_range_info)
            ),
            # Facets list endpoint
            web.route("*", "/api/ui/event-platform/llmobs/facets", with_cors(self.handle_facets_list)),
            # Legacy logs-analytics endpoints
            web.route("*", "/api/v1/logs-analytics/list", with_cors(self.handle_logs_analytics_list)),
            web.route("*", "/api/v1/logs-analytics/list/{request_id}", with_cors(self.handle_logs_analytics_get)),
            web.route("*", "/api/v1/logs-analytics/aggregate", with_cors(self.handle_aggregate)),
            web.route("*", "/api/v1/logs-analytics/fetch_one", with_cors(self.handle_fetch_one)),
            # LLM Obs trace endpoint
            web.route("*", "/api/ui/llm-obs/v1/trace/{trace_id}", with_cors(self.handle_trace)),
            # Query scalar endpoint
            web.route("*", "/api/ui/query/scalar", with_cors(self.handle_query_scalar)),
        ]
