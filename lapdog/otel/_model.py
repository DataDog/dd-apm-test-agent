"""Decode normalized OTLP spans, typed attributes, and identifiers.

Span attributes override resource and scope attributes. Invalid span identifiers
produce warnings without discarding valid spans from the same batch.
"""

import base64
from dataclasses import dataclass
import json
from typing import Any
from typing import Dict
from typing import Iterator
from typing import List
from typing import Optional
from typing import Set


Json = Dict[str, Any]


def warning(warnings: Set[str], name: str) -> None:
    warnings.add("otel_warning_" + name)


def text(value: Any) -> str:
    if isinstance(value, str):
        return value
    if value is None:
        return ""
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def decode_value(value: Json) -> Any:
    for key in ("string_value", "bool_value", "bytes_value", "double_value"):
        if key in value:
            return value[key]
    if "int_value" in value:
        return int(value["int_value"])
    if "array_value" in value:
        return [decode_value(item) for item in value["array_value"].get("values", [])]
    if "kvlist_value" in value:
        return attributes(value["kvlist_value"].get("values", []))
    return None


def attributes(values: Any) -> Json:
    if isinstance(values, dict):
        # Some event producers use a map instead of OTLP KeyValue entries.
        return {key: decode_value(value) if isinstance(value, dict) else value for key, value in values.items()}
    return {item["key"]: decode_value(item.get("value", {})) for item in values or []}


def identifier(value: str, size: int, allow_empty: bool = False) -> str:
    decoded = base64.b64decode(value, validate=True)
    if allow_empty and not decoded:
        return ""
    if len(decoded) != size or not any(decoded):
        raise ValueError("invalid OTel identifier")
    return decoded.hex() if size == 16 else str(int.from_bytes(decoded, "big"))


def indexed(values: Json, prefix: str) -> List[Json]:
    groups: Dict[int, Json] = {}
    for key, value in values.items():
        if not key.startswith(prefix):
            continue
        index, separator, name = key[len(prefix) :].partition(".")
        if separator and index.isdecimal():
            groups.setdefault(int(index), {})[name] = value
    return [groups[index] for index in sorted(groups)]


@dataclass
class SourceSpan:
    trace_id: str
    span_id: str
    parent_id: str
    raw: Json
    attrs: Json
    resource: Json
    scope: Json

    @property
    def start(self) -> int:
        return int(self.raw.get("start_time_unix_nano", 0))

    @property
    def service(self) -> str:
        return text(self.attrs.get("service.name", ""))

    def first(self, *keys: str) -> Any:
        for key in keys:
            value = self.attrs.get(key)
            if value is not None and value != "":
                return value
        return ""


def source_spans(payload: Json, warnings: Set[str]) -> Iterator[SourceSpan]:
    for resource in payload.get("resource_spans", []):
        resource_attrs = attributes(resource.get("resource", {}).get("attributes", []))
        for scope in resource.get("scope_spans", []):
            scope_data = scope.get("scope", {})
            inherited = dict(resource_attrs)
            inherited.update(attributes(scope_data.get("attributes", [])))
            inherited["otel.library.name"] = scope_data.get("name", "")
            inherited["otel.library.version"] = scope_data.get("version", "")
            for raw in scope.get("spans", []):
                try:
                    attrs = dict(inherited)
                    attrs.update(attributes(raw.get("attributes", [])))
                    yield SourceSpan(
                        identifier(raw.get("trace_id", ""), 16),
                        identifier(raw.get("span_id", ""), 8),
                        identifier(raw.get("parent_span_id", ""), 8, allow_empty=True),
                        raw,
                        attrs,
                        resource.get("resource", {}),
                        scope_data,
                    )
                except (TypeError, ValueError, KeyError):
                    warning(warnings, "invalid_span")


def load_json(value: Any, warnings: Optional[Set[str]] = None, code: str = "params_malformed") -> Any:
    if not isinstance(value, str):
        return value
    try:
        return json.loads(value)
    except (ValueError, TypeError):
        pass
    try:
        # Recover adjacent JSON values emitted by older event producers.
        for before, after in (("}{", "},{"), ("][", "],["), ("]{", "],{"), ("}[", "},[")):
            value = value.replace(before, after)
        return json.loads(value)
    except (ValueError, TypeError):
        if warnings is not None:
            warning(warnings, code)
        return None
