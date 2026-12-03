"""Convert normalized OTLP batches to LLMObs spans without I/O or storage.

Bounded state preserves relationships across exports within each session.
Results contain new spans and full replacements. Trace IDs are
stable and use all 128 bits of the OTel trace ID.
"""

from collections import OrderedDict
import copy
from dataclasses import dataclass
from dataclasses import field
import time
from typing import Callable
from typing import Dict
from typing import List
from typing import Optional
from typing import Set
from typing import Tuple
import uuid

from lapdog.span_store import estimate_size

from ._mapping import COST_KEYS
from ._mapping import SESSION_KEYS
from ._mapping import USD_COST_KEYS
from ._mapping import comparable_usage
from ._mapping import inferred_kind
from ._mapping import map_span
from ._mapping import relevant
from ._mapping import sdk_owned
from ._mapping import span_kind
from ._mapping import token_usage
from ._model import Json
from ._model import SourceSpan
from ._model import attributes
from ._model import identifier
from ._model import source_spans
from ._model import text
from ._model import warning


_NAMESPACE = uuid.UUID("f47ac10b-58cc-4372-a567-0e02b2c3d479")
_TraceKey = Tuple[Optional[str], str]


@dataclass
class ConversionResult:
    """Updates are complete replacements, not partial merge patches.

    Accepted spans are never retracted. Invalid revisions produce warnings
    and retain the last accepted data.
    """

    spans: List[Json] = field(default_factory=list)
    updates: List[Json] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    # Candidate parents absent from the converter cache; storage may still have them.
    unresolved_parents: Dict[Tuple[str, str], str] = field(default_factory=dict)


@dataclass
class _Trace:
    sources: Dict[str, SourceSpan] = field(default_factory=dict)
    emitted: Dict[str, Json] = field(default_factory=dict)
    stored_parents: Set[str] = field(default_factory=set)
    trace_id: str = ""
    last_seen: float = 0
    size: int = 0


def _cyclic(sources: Dict[str, SourceSpan]) -> bool:
    complete: Set[str] = set()
    for source in sources:
        path: Set[str] = set()
        current = source
        while current and current in sources and current not in complete:
            if current in path:
                return True
            path.add(current)
            current = sources[current].parent_id
        complete.update(path)
    return False


def _parents(sources: Dict[str, SourceSpan], kept: Set[str], stored: Set[str]) -> Dict[str, str]:
    parents = {}
    for key in kept:
        parent = sources[key].parent_id
        while parent and parent not in kept:
            if parent not in sources:
                if parent not in stored:
                    parent = ""
                break
            if str(sources[parent].attrs.get("_dd.llmobs.submitted", "")) == "1":
                break
            parent = sources[parent].parent_id
        parents[key] = parent
    return parents


def _kind_decisions(
    sources: Dict[str, SourceSpan], kept: Set[str], parents: Dict[str, str], partial: bool
) -> Tuple[Dict[str, str], Dict[str, str]]:
    kinds = {key: span_kind(sources[key], set()) for key in kept}
    matches = {
        key: inferred_kind(sources[key])
        for key in kept
        if kinds[key] == "workflow" and not sources[key].first("openinference.span.kind", "langfuse.observation.type")
    }
    matches = {key: value for key, value in matches.items() if value}
    has_sdk = any(
        sdk_owned(span)
        or str(span.attrs.get("_dd.llmobs.submitted", "")) == "1"
        or span.first("llmobs_trace_id")
        for span in sources.values()
    )
    inferred = {}
    if not has_sdk and "llm" not in kinds.values():
        usage_below: Set[str] = set()
        for key in kept:
            if token_usage(sources[key], set()):
                parent = parents[key]
                while parent in kept and parent not in usage_below:
                    usage_below.add(parent)
                    parent = parents[parent]
        owners: Dict[str, str] = {}
        for key in sorted(matches, key=int):
            if key not in usage_below:
                response = sources[key].attrs.get("gen_ai.response.id")
                if response:
                    call = text(
                        [
                            response,
                            sources[key].first("gen_ai.request.model", "gen_ai.response.model"),
                            comparable_usage(token_usage(sources[key], set()), remove_redundant_total=False),
                        ]
                    )
                    owners.setdefault(call, key)
        for key in matches:
            if partial or key in usage_below:
                continue
            response = sources[key].attrs.get("gen_ai.response.id")
            call = text(
                [
                    response,
                    sources[key].first("gen_ai.request.model", "gen_ai.response.model"),
                    comparable_usage(token_usage(sources[key], set()), remove_redundant_total=False),
                ]
            )
            if response and owners.get(call) != key:
                continue
            inferred[key] = "llm"
        kinds.update(inferred)
    usage = {key: comparable_usage(token_usage(sources[key], set())) for key in kept if kinds[key] == "llm"}
    children: Dict[str, List[str]] = {}
    for key in usage:
        if parents[key] in usage:
            children.setdefault(parents[key], []).append(key)
    duplicates = {}
    for key, own_usage in usage.items():
        for child in sorted(children.get(key, []), key=int):
            if own_usage == usage[child] and own_usage or not own_usage and usage[child]:
                duplicates[key] = child
                break
        if not own_usage and key not in duplicates and usage.get(parents[key]):
            duplicates[key] = parents[key]
    for key, kind in inferred.items():
        parent = parents[key]
        if inferred.get(parent) == kind and comparable_usage(token_usage(sources[key], set())) == comparable_usage(
            token_usage(sources[parent], set())
        ):
            previous = duplicates.get(parent)
            if previous is None or int(key) < int(previous):
                duplicates[parent] = key
    for key in duplicates:
        kinds[key] = "workflow"
    return kinds, duplicates


def _transfer_costs(output: Dict[str, Json], duplicates: Dict[str, str]) -> None:
    sources = []
    for key in duplicates:
        path: Set[str] = set()
        target = key
        while target in duplicates and target not in path:
            path.add(target)
            target = duplicates[target]
        if target not in path and target in output:
            sources.append((len(path), int(key), key, target))
    for _, _, key, target in sorted(sources):
        for metric in set(USD_COST_KEYS.values()) | set(COST_KEYS.values()):
            if metric in output[key]["metrics"]:
                output[target]["metrics"].setdefault(metric, output[key]["metrics"].pop(metric))


def _links(source: SourceSpan, kept: Set[str], llmobs_trace_id: str) -> List[Json]:
    links = []
    for raw in source.raw.get("links", []):
        try:
            trace_id = identifier(raw.get("trace_id", ""), 16)
            span_id = identifier(raw.get("span_id", ""), 8)
        except (ValueError, TypeError):
            continue
        target = (
            llmobs_trace_id
            if trace_id == source.trace_id and span_id in kept
            else trace_id if int(trace_id, 16) >= 2**64 else str(int(trace_id, 16))
        )
        link: Json = {"trace_id": target, "span_id": span_id}
        values = attributes(raw.get("attributes", []))
        if values:
            sanitized: Json = {}
            for key in sorted(values):
                sanitized.setdefault(key.replace(".", "_"), text(values[key]))
            link["attributes"] = sanitized
        links.append(link)
    return links


def _convert_trace(state: _Trace, partial: bool, warnings: Set[str]) -> Dict[str, Json]:
    sources = state.sources
    if _cyclic(sources):
        warning(warnings, "cyclic_trace")
        return {}
    kept = {key for key, source in sources.items() if relevant(source) and not sdk_owned(source)}
    if not kept:
        return {}
    ordered = sorted(kept, key=lambda key: (sources[key].start, int(key)))
    if not state.trace_id:
        sdk_ids = [
            text(span.attrs["llmobs_trace_id"])
            for span in sorted(sources.values(), key=lambda span: (span.start, int(span.span_id)))
            if span.attrs.get("llmobs_trace_id")
        ]
        state.trace_id = sdk_ids[0] if sdk_ids else uuid.uuid5(_NAMESPACE, sources[ordered[0]].trace_id).hex
    ml_app = sources[ordered[0]].service
    parents = _parents(sources, kept, state.stored_parents)
    kinds, duplicates = _kind_decisions(sources, kept, parents, partial)
    sdk_parent = next(
        (
            text(span.attrs.get("llmobs_parent_id", ""))
            for span in sources.values()
            if span.attrs.get("llmobs_trace_id")
        ),
        "",
    )
    output = {}
    for key in ordered:
        source = sources[key]
        item = map_span(source, kinds[key], state.trace_id, parents[key] or sdk_parent, ml_app)
        links = _links(source, kept, state.trace_id)
        if links:
            item["span_links"] = links
        output[key] = item
    _transfer_costs(output, duplicates)
    if not sdk_parent:
        for key in ordered:
            session = sources[key].first(*SESSION_KEYS)
            if not session:
                continue
            root = key
            while parents[root] in kept:
                root = parents[root]
            if parents[root] or output[root].get("session_id"):
                continue
            session = text(session)
            output[root]["session_id"] = session
            output[root]["tags"] = sorted(
                set(output[root]["tags"]) | {"session_id:" + session, "conversation_id:" + session}
            )
    for item in output.values():
        warnings.update(item.get("collection_errors", []))
    return output


class OTLPConverter:
    """Bounded, session-isolated conversion state for split OTLP exports.

    The default window is five minutes, 1,024 traces and approximately 32 MiB.
    The server can pass a budget derived from LAPDOG_MAX_MEMORY when wiring this
    converter into intake. No files, network calls or background tasks are used.
    """

    def __init__(
        self,
        max_bytes: Optional[int] = 32 * 1024 * 1024,
        max_traces: int = 1024,
        ttl_seconds: float = 300,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if max_bytes is not None and max_bytes <= 0 or max_traces <= 0 or ttl_seconds <= 0:
            raise ValueError("converter limits must be positive")
        self.max_bytes = max_bytes
        self.max_traces = max_traces
        self.ttl_seconds = ttl_seconds
        self.clock = clock
        self._traces: "OrderedDict[_TraceKey, _Trace]" = OrderedDict()
        self.estimated_bytes = 0
        self.evicted_traces = 0
        self.expired_traces = 0

    @property
    def retained_trace_count(self) -> int:
        return len(self._traces)

    def clear(self) -> None:
        self._traces.clear()
        self.estimated_bytes = 0

    def clear_session(self, session_token: Optional[str]) -> None:
        """Forget conversion state when a test session starts again."""
        for key in list(self._traces):
            if key[0] == session_token:
                self._discard(key)

    def stage(self, payload: Json, session_token: Optional[str] = None) -> Tuple["OTLPConverter", ConversionResult]:
        """Convert on a copy; accept the returned converter only after storage succeeds.

        Copy only traces in this batch. Unchanged traces share their state until
        a later batch touches them, keeping retry handling within the same limits.
        """
        staged = copy.copy(self)
        staged._traces = self._traces.copy()
        keys = {(session_token, source.trace_id) for source in source_spans(payload, set())}
        for key in keys:
            if key in staged._traces:
                staged._traces[key] = copy.deepcopy(staged._traces[key])
        return staged, staged.convert(payload, session_token=session_token)

    def _discard(self, key: _TraceKey) -> None:
        self.estimated_bytes -= self._traces.pop(key).size

    def remember_stored_parents(self, spans: List[Json]) -> None:
        """Retain parent links confirmed by storage for later revisions and retries."""
        for span in spans:
            state = self._traces.get((None, span["apm_trace_id"]))
            parent = span["parent_id"]
            if state is None or parent == "undefined" or parent in state.sources:
                continue
            state.emitted[span["span_id"]]["parent_id"] = parent
            if parent not in state.stored_parents:
                state.stored_parents.add(parent)
                size = estimate_size(parent)
                state.size += size
                self.estimated_bytes += size
        while self._traces and self.max_bytes is not None and self.estimated_bytes > self.max_bytes:
            self._discard(next(iter(self._traces)))
            self.evicted_traces += 1

    def expire(self) -> None:
        now = self.clock()
        while self._traces:
            key = next(iter(self._traces))
            if now - self._traces[key].last_seen < self.ttl_seconds:
                break
            self._discard(key)
            self.expired_traces += 1

    def convert(self, payload: Json, session_token: Optional[str] = None, partial: bool = False) -> ConversionResult:
        self.expire()
        result = ConversionResult()
        warnings: Set[str] = set()
        touched: Dict[_TraceKey, _Trace] = {}
        previous_sources: Dict[_TraceKey, Dict[str, SourceSpan]] = {}
        for source in source_spans(payload, warnings):
            key = (session_token, source.trace_id)
            state = self._traces.get(key)
            if state is None:
                state = _Trace()
                self._traces[key] = state
            if source.span_id in state.emitted and (not relevant(source) or sdk_owned(source)):
                warning(warnings, "span_revision_ignored")
                continue
            if key not in previous_sources:
                previous_sources[key] = dict(state.sources)
            state.sources[source.span_id] = copy.deepcopy(source)
            state.last_seen = self.clock()
            self._traces.move_to_end(key)
            touched[key] = state
        for key, state in touched.items():
            if _cyclic(state.sources):
                warning(warnings, "cyclic_trace")
                state.sources = previous_sources[key]
            mapped = _convert_trace(state, partial, warnings)
            for span_id, span in mapped.items():
                previous = state.emitted.get(span_id)
                if previous is None:
                    result.spans.append(copy.deepcopy(span))
                elif previous != span:
                    result.updates.append(copy.deepcopy(span))
                else:
                    continue
                if span["parent_id"] == "undefined":
                    parent = state.sources[span_id].parent_id
                    while parent in state.sources:
                        parent = state.sources[parent].parent_id
                    if parent:
                        result.unresolved_parents[(span["trace_id"], span_id)] = parent
            state.emitted = mapped
            self.estimated_bytes -= state.size
            state.size = sum(
                estimate_size(source.raw) + estimate_size(source.attrs) for source in state.sources.values()
            )
            state.size += sum(estimate_size(span) for span in mapped.values())
            state.size += sum(estimate_size(parent) for parent in state.stored_parents)
            self.estimated_bytes += state.size
        while (
            len(self._traces) > self.max_traces or self.max_bytes is not None and self.estimated_bytes > self.max_bytes
        ):
            self._discard(next(iter(self._traces)))
            self.evicted_traces += 1
        result.warnings = sorted(warnings)
        return result
