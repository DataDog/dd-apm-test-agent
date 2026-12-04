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

from ._mapping import SESSION_KEYS
from ._mapping import inferred_kind
from ._mapping import map_span
from ._mapping import relevant
from ._mapping import sdk_owned
from ._mapping import span_kind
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
    # Refill local storage after eviction without forwarding the same export again.
    replays: List[Json] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    # Candidate parents absent from the converter cache; storage may still have them.
    unresolved_parents: Dict[Tuple[str, str], str] = field(default_factory=dict)


@dataclass
class _Trace:
    sources: Dict[str, SourceSpan] = field(default_factory=dict)
    emitted: Dict[str, Json] = field(default_factory=dict)
    stored_parents: Dict[str, List[str]] = field(default_factory=dict)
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


def _parents(
    sources: Dict[str, SourceSpan], kept: Set[str], stored: Dict[str, List[str]]
) -> Tuple[Dict[str, str], Dict[str, List[str]]]:
    parents = {}
    paths = {}
    for key in kept:
        parent = sources[key].parent_id
        path = []
        while parent and parent not in kept:
            path.append(parent)
            if parent not in sources:
                if parent in stored:
                    path.extend(stored[parent][1:])
                    parent = stored[parent][-1]
                else:
                    parent = ""
                break
            if str(sources[parent].attrs.get("_dd.llmobs.submitted", "")) == "1":
                break
            parent = sources[parent].parent_id
        if parent and (not path or path[-1] != parent):
            path.append(parent)
        parents[key] = parent
        paths[key] = path
    return parents, paths


def restore_parents(
    spans: List[Json], candidates: Dict[Tuple[str, str], str], lookup: Callable[[str, str], Optional[Json]]
) -> None:
    """Restore confirmed parents when the new source path matches the stored path."""
    for span in spans:
        trace_id, span_id = span["trace_id"], span["span_id"]
        candidate = candidates.get((trace_id, span_id))
        if not candidate:
            continue
        if lookup(trace_id, candidate) is not None:
            span["parent_id"] = candidate
            continue
        previous = lookup(trace_id, span_id)
        path = span.get("_lapdog_otlp_parent_path", [])
        old_path = previous.get("_lapdog_otlp_parent_path", []) if previous else []
        if previous and path and old_path[: len(path)] == path:
            parent = previous.get("parent_id", "undefined")
            if parent != "undefined" and lookup(trace_id, parent) is not None:
                span["parent_id"] = parent
                span["_lapdog_otlp_parent_path"] = list(old_path)


def _kind_decisions(sources: Dict[str, SourceSpan], kept: Set[str], partial: bool) -> Dict[str, str]:
    kinds = {key: span_kind(sources[key], set()) for key in kept}
    has_sdk = any(
        sdk_owned(span) or str(span.attrs.get("_dd.llmobs.submitted", "")) == "1" or span.first("llmobs_trace_id")
        for span in sources.values()
    )
    if not partial and not has_sdk and "llm" not in kinds.values():
        for key in kept:
            if kinds[key] == "workflow" and not sources[key].first(
                "openinference.span.kind", "langfuse.observation.type"
            ):
                if inferred_kind(sources[key]):
                    kinds[key] = "llm"
    return kinds


def unresolved_link_targets(spans: List[Json]) -> Set[Tuple[str, str]]:
    """Return original OTel identities whose converted trace IDs are not yet known."""
    return {
        (link["trace_id"], link["span_id"])
        for span in spans
        for link in span.get("_lapdog_otlp_links", [])
        if not link["resolved"]
    }


def restore_links(
    spans: List[Json],
    lookup: Callable[[str, str], Optional[Json]],
    targets: Optional[Dict[Tuple[str, str], str]] = None,
) -> None:
    """Resolve original OTel targets from retained targets or an earlier source version."""
    for span in spans:
        originals = span.get("_lapdog_otlp_links", [])
        if not any(not link["resolved"] for link in originals):
            continue
        previous = lookup(span["trace_id"], span["span_id"]) or {}
        known = {
            (original["trace_id"], original["span_id"]): link["trace_id"]
            for original, link in zip(previous.get("_lapdog_otlp_links", []), previous.get("span_links", []))
            if original["resolved"]
        }
        known.update(targets or {})
        for original, link in zip(originals, span.get("span_links", [])):
            target = known.get((original["trace_id"], original["span_id"]))
            if not original["resolved"] and target is not None:
                link["trace_id"] = target
                original["resolved"] = True


def _links(source: SourceSpan, targets: Dict[Tuple[str, str], str]) -> Tuple[List[Json], List[Json]]:
    links = []
    originals = []
    for raw in source.raw.get("links", []):
        try:
            trace_id = identifier(raw.get("trace_id", ""), 16)
            span_id = identifier(raw.get("span_id", ""), 8)
        except (ValueError, TypeError):
            continue
        target = targets.get((trace_id, span_id), trace_id if int(trace_id, 16) >= 2**64 else str(int(trace_id, 16)))
        link: Json = {"trace_id": target, "span_id": span_id}
        values = attributes(raw.get("attributes", []))
        if values:
            sanitized: Json = {}
            for key in sorted(values):
                sanitized.setdefault(key.replace(".", "_"), text(values[key]))
            link["attributes"] = sanitized
        links.append(link)
        originals.append({"trace_id": trace_id, "span_id": span_id, "resolved": (trace_id, span_id) in targets})
    return links, originals


def _trace_id(sources: Dict[str, SourceSpan]) -> str:
    kept = [source for source in sources.values() if relevant(source) and not sdk_owned(source)]
    if not kept:
        return ""
    sdk_ids = [
        text(source.attrs["llmobs_trace_id"])
        for source in sorted(sources.values(), key=lambda source: (source.start, int(source.span_id)))
        if source.attrs.get("llmobs_trace_id")
    ]
    return sdk_ids[0] if sdk_ids else uuid.uuid5(_NAMESPACE, kept[0].trace_id).hex


def _convert_trace(
    state: _Trace, partial: bool, warnings: Set[str], targets: Dict[Tuple[str, str], str]
) -> Dict[str, Json]:
    sources = state.sources
    if _cyclic(sources):
        warning(warnings, "cyclic_trace")
        return {}
    kept = {key for key, source in sources.items() if relevant(source) and not sdk_owned(source)}
    if not kept:
        return {}
    ordered = sorted(kept, key=lambda key: (sources[key].start, int(key)))
    ml_app = sources[ordered[0]].service
    parents, paths = _parents(sources, kept, state.stored_parents)
    kinds = _kind_decisions(sources, kept, partial)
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
        item["_lapdog_otlp_parent_path"] = paths[key]
        links, originals = _links(source, targets)
        if links:
            item["span_links"] = links
            item["_lapdog_otlp_links"] = originals
            restore_links([item], lambda trace_id, span_id: state.emitted.get(span_id))
        output[key] = item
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

        Copy traces in this batch and cached traces that link to them.
        Other traces share their state until a later batch touches them.
        """
        staged = copy.copy(self)
        staged._traces = self._traces.copy()
        keys = self._affected_traces(payload, session_token)
        for key in keys:
            if key in staged._traces:
                staged._traces[key] = copy.deepcopy(staged._traces[key])
        return staged, staged.convert(payload, session_token=session_token)

    def _affected_traces(self, payload: Json, session_token: Optional[str]) -> Set[_TraceKey]:
        """Include cached traces whose links target this batch, so late targets update those links."""
        targets = {source.trace_id for source in source_spans(payload, set())}
        keys = {(session_token, trace_id) for trace_id in targets}
        for key, state in self._traces.items():
            if key[0] != session_token or key in keys:
                continue
            for source in state.sources.values():
                for link in source.raw.get("links", []):
                    try:
                        target = identifier(link.get("trace_id", ""), 16)
                    except (ValueError, TypeError):
                        continue
                    if target in targets:
                        keys.add(key)
        return keys

    def _discard(self, key: _TraceKey) -> None:
        self.estimated_bytes -= self._traces.pop(key).size

    def remember_stored_context(self, spans: List[Json], session_token: Optional[str] = None) -> None:
        """Retain stored parent paths and resolved links for later revisions and retries."""
        for span in spans:
            state = self._traces.get((session_token, span["apm_trace_id"]))
            if state is None:
                continue
            emitted = state.emitted[span["span_id"]]
            old_link_size = estimate_size(emitted)
            for key in ("span_links", "_lapdog_otlp_links"):
                if key in span:
                    emitted[key] = copy.deepcopy(span[key])
            link_size = estimate_size(emitted) - old_link_size
            state.size += link_size
            self.estimated_bytes += link_size
            parent = span["parent_id"]
            if parent == "undefined":
                continue
            missing = state.sources[span["span_id"]].parent_id
            while (
                missing in state.sources
                and missing not in state.emitted
                and str(state.sources[missing].attrs.get("_dd.llmobs.submitted", "")) != "1"
            ):
                missing = state.sources[missing].parent_id
            if not missing or missing in state.sources:
                continue
            path = span["_lapdog_otlp_parent_path"]
            if not path or path[-1] != parent:
                continue
            old_size = estimate_size(state.stored_parents) + estimate_size(state.emitted[span["span_id"]])
            state.emitted[span["span_id"]]["parent_id"] = parent
            state.emitted[span["span_id"]]["_lapdog_otlp_parent_path"] = list(path)
            state.stored_parents[missing] = path[path.index(missing) :]
            size = estimate_size(state.stored_parents) + estimate_size(state.emitted[span["span_id"]]) - old_size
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

    def convert(
        self,
        payload: Json,
        session_token: Optional[str] = None,
        partial: bool = False,
        is_retained: Optional[Callable[[str, str], bool]] = None,
    ) -> ConversionResult:
        self.expire()
        affected = self._affected_traces(payload, session_token)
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
        for key in affected:
            if key in self._traces:
                touched.setdefault(key, self._traces[key])
        for key, state in touched.items():
            if _cyclic(state.sources):
                warning(warnings, "cyclic_trace")
                state.sources = previous_sources[key]
            if not state.trace_id:
                state.trace_id = _trace_id(state.sources)
        targets = {
            (key[1], span_id): state.trace_id
            for key, state in self._traces.items()
            if key[0] == session_token and state.trace_id
            for span_id, source in state.sources.items()
            if relevant(source) and not sdk_owned(source)
        }
        for key, state in touched.items():
            mapped = _convert_trace(state, partial, warnings, targets)
            for span_id, span in mapped.items():
                previous = state.emitted.get(span_id)
                if previous is None:
                    result.spans.append(copy.deepcopy(span))
                elif previous != span:
                    result.updates.append(copy.deepcopy(span))
                elif is_retained is not None and not is_retained(span["trace_id"], span_id):
                    result.replays.append(copy.deepcopy(span))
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
            state.size += estimate_size(state.stored_parents)
            self.estimated_bytes += state.size
        while (
            len(self._traces) > self.max_traces or self.max_bytes is not None and self.estimated_bytes > self.max_bytes
        ):
            self._discard(next(iter(self._traces)))
            self.evicted_traces += 1
        result.warnings = sorted(warnings)
        return result
