"""Convert GenAI and vendor message formats to LLMObs inputs and outputs.

Images and audio use typed media fields. Unsupported inline bytes are removed
with a warning instead of being copied into message text.
"""

import re
from typing import Any
from typing import List
from typing import Set
from typing import Tuple

from ._model import Json
from ._model import SourceSpan
from ._model import attributes
from ._model import indexed
from ._model import load_json
from ._model import text
from ._model import warning


def _content(value: Any) -> str:
    if isinstance(value, str):
        nested = load_json(value)
        if isinstance(nested, dict) and isinstance(nested.get("text"), str):
            return str(nested["text"])
        if isinstance(nested, list):
            parts = [item["text"] for item in nested if isinstance(item, dict) and isinstance(item.get("text"), str)]
            if parts:
                return " ".join(parts)
        return value
    if isinstance(value, dict) and isinstance(value.get("text"), str):
        return str(value["text"])
    if isinstance(value, list):
        return " ".join(_content(item) for item in value if isinstance(item, (str, dict)))
    return ""


_DATA_URI = re.compile(r"data:[^\s\"'<>]*?;base64,[a-z0-9+/=_\-.]+", re.IGNORECASE)
_BYTE_KEYS = {"data", "bytes", "inlineData", "inline_data", "b64_json", "base64", "file_data"}


def _scrub_bytes(
    value: Any, key: str = "", byte_context: bool = False, encoded: bool = False, depth: int = 0
) -> Tuple[Any, bool]:
    if depth > 64:
        return "[media blob]", True
    if isinstance(value, str):
        if value.startswith("@@@langfuseMedia:") and value.endswith("@@@"):
            return value, False
        if _DATA_URI.search(value):
            return _DATA_URI.sub("[media blob]", value), True
        if value and (key in _BYTE_KEYS or key == "input_audio" and byte_context) and (byte_context or key != "data"):
            return "[media blob]", True
        if key in ("content", "response") and value.lstrip().startswith("["):
            decoded = load_json(value)
            if isinstance(decoded, list):
                clean, dropped = _scrub_bytes(decoded, key, byte_context, encoded, depth + 1)
                if dropped:
                    return text(clean), True
        return value, False
    if isinstance(value, list):
        items = [_scrub_bytes(item, key, byte_context, encoded, depth + 1) for item in value]
        return [item for item, _ in items], any(dropped for _, dropped in items)
    if isinstance(value, dict):
        kind = str(value.get("type", "")).lower()
        encoded = (
            encoded
            or key in ("inlineData", "inline_data")
            or kind in ("base64", "input_audio", "image", "audio")
            or value.get("source_type") == "base64"
        )
        mimes = [str(value.get(name, "")).lower().split(";", 1)[0] for name in ("mime_type", "media_type", "mimeType")]
        context = byte_context or encoded or any(mime and not mime.startswith("text/") for mime in mimes)
        if kind == "text" and not encoded:
            context = False
        output: Json = {}
        dropped = False
        for child_key, item in value.items():
            if (
                child_key == "data"
                and not encoded
                and any(mime == "application/json" or mime.endswith("+json") for mime in mimes)
            ):
                decoded = load_json(item)
                if decoded is not None:
                    clean, removed = _scrub_bytes(decoded, depth=depth + 1)
                    output[child_key] = text(clean) if removed else item
                    dropped = dropped or removed
                    continue
            output[child_key], removed = _scrub_bytes(item, child_key, context, encoded, depth + 1)
            dropped = dropped or removed
        return output, dropped
    return value, False


def _contains_bytes(value: Any) -> bool:
    return _scrub_bytes(value)[1]


def _provider_part(block: Any, warnings: Set[str]) -> Json:
    if isinstance(block, str):
        return {"type": "text", "content": block}
    if not isinstance(block, dict):
        return {}
    kind = block.get("type", "")
    if kind in ("text", "input_text", "output_text", "refusal"):
        return {"type": "text", "content": block.get("text", block.get("refusal", block.get("content", "")))}
    if kind in ("tool_use", "function_call", "tool-call"):
        return {
            "type": "tool_call",
            "name": block.get("name", block.get("toolName", "")),
            "id": block.get("id", block.get("call_id", block.get("toolCallId", ""))),
            "arguments": block.get("input", block.get("arguments", block.get("args"))),
        }
    if kind in ("tool_result", "function_call_output", "tool-result"):
        response = block.get("content", block.get("output", block.get("result")))
        if isinstance(response, dict) and response.get("type") in ("text", "json") and "value" in response:
            response = response["value"]
        return {
            "type": "tool_result",
            "id": block.get("tool_use_id", block.get("call_id", block.get("toolCallId", ""))),
            "response": response,
        }
    if kind == "file" and not block.get("file_id") and isinstance(block.get("data"), str):
        mime = str(block.get("mediaType", block.get("mimeType", block.get("mime_type", "")))).lower()
        modality = mime.split("/", 1)[0] if mime.startswith(("image/", "audio/")) else "media"
        data = block["data"]
        if data.startswith(("http://", "https://", "data:")):
            return {"type": "uri", "uri": data, "modality": modality}
        return {"type": "blob", "content": data, "mime_type": mime, "modality": modality}
    if kind in ("blob", "uri", "file", "tool_call", "tool_call_response"):
        return block
    if kind in ("image_url", "input_image", "audio_url"):
        url = block.get("image_url", block.get("audio_url", ""))
        if isinstance(url, dict):
            url = url.get("url", "")
        return {"type": "uri", "uri": url, "modality": "audio" if kind == "audio_url" else "image"}
    if kind in ("input_audio", "image", "audio"):
        if isinstance(block.get("image"), str):
            return {"type": "uri", "uri": block["image"], "modality": "image"}
        source = block.get("source", block.get("input_audio", block))
        if isinstance(source, str) and source:
            if source.startswith("@@@langfuseMedia:"):
                return {"type": "text", "content": source}
            return {"type": "blob", "modality": "audio", "mime_type": "audio/wav", "content": source}
        if isinstance(source, dict):
            if source.get("type") == "url" or "url" in source:
                return {"type": "uri", "uri": source.get("url", ""), "modality": kind}
            data = source.get("data", source.get("base64", ""))
            if isinstance(data, str) and data.startswith("@@@langfuseMedia:"):
                return {"type": "text", "content": data}
            if data:
                return {
                    "type": "blob",
                    "modality": "image" if kind == "image" else "audio",
                    "mime_type": source.get(
                        "media_type",
                        source.get("mime_type", "audio/" + source.get("format", "wav") if kind != "image" else ""),
                    ),
                    "content": data,
                }
    # Unknown byte-bearing blocks must never be serialized as message text.
    if _contains_bytes(block):
        warning(warnings, "media_bytes_dropped")
        clean, _ = _scrub_bytes(block)
        if isinstance(clean, dict) and isinstance(clean.get("text"), str) and clean["text"]:
            return {"type": "text", "content": clean["text"]}
        return {"type": "blob", "modality": "media", "mime_type": block.get("mime_type", ""), "content": ""}
    content = _content(block)
    return {"type": "text", "content": content} if content else {}


def _tool_call(part: Json) -> Json:
    if not isinstance(part.get("name"), str):
        return {}
    result = {"name": part["name"]}
    if part.get("id"):
        result["tool_id"] = part["id"]
    if part.get("arguments") is not None:
        value = part["arguments"]
        decoded = load_json(value)
        result["arguments"] = decoded if isinstance(decoded, dict) else value
    return result


def normalize_message(message: Json, default_role: str, warnings: Set[str]) -> Json:
    role = message.get("role", default_role)
    result: Json = {"role": role}
    parts = message.get("parts")
    content = message.get("content", message.get("refusal", ""))
    if not isinstance(parts, list):
        if isinstance(content, str) and content:
            # Plain content is literal; decode only recognizable provider content blocks.
            decoded = load_json(content)
            if isinstance(decoded, list) and any(isinstance(item, dict) and "type" in item for item in decoded):
                parts = [_provider_part(item, warnings) for item in decoded]
            else:
                result["content"] = content
                parts = []
        elif isinstance(content, list):
            parts = [_provider_part(item, warnings) for item in content]
        else:
            parts = []
        for call in message.get("tool_calls", []) or []:
            if isinstance(call, dict):
                function = call.get("function", call)
                parts.append(
                    {
                        "type": "tool_call",
                        "name": function.get("name", ""),
                        "id": call.get("id", ""),
                        "arguments": function.get("arguments"),
                    }
                )
        if role == "tool" and message.get("tool_call_id"):
            result.pop("content", None)
            parts.append({"type": "tool_result", "id": message["tool_call_id"], "response": content})
    content_parts = []
    for part in parts:
        if not isinstance(part, dict):
            continue
        if part.get("_dropped"):
            warning(warnings, "media_bytes_dropped")
        kind = part.get("type", "")
        if kind == "uri" and isinstance(part.get("uri"), str) and part["uri"].lower().startswith("data:"):
            header, separator, data = part["uri"][5:].partition(",")
            mime = header.split(";", 1)[0].lower()
            modality = (
                mime.split("/", 1)[0]
                if mime.startswith(("audio/", "image/"))
                else "media" if mime else part.get("modality", "")
            )
            part = {"type": "blob", "mime_type": mime, "modality": modality, "content": data if separator else ""}
            kind = "blob"
        if kind == "tool_call":
            call = _tool_call(part)
            if call:
                result.setdefault("tool_calls", []).append(call)
        elif kind in ("tool_result", "tool_call_response"):
            if part.get("response") is not None:
                response = part["response"]
                if _contains_bytes(response):
                    nested = normalize_message({"role": role, "content": response}, role, warnings)
                    rendered = nested.get("content", "")
                    content_parts.append(rendered)
                    for field in ("audio_parts", "image_parts"):
                        result.setdefault(field, []).extend(nested.get(field, []))
                else:
                    rendered = response if isinstance(response, str) else text(response)
                item = {"result": rendered}
                if part.get("id"):
                    item["tool_id"] = str(part["id"]).strip()
                if part.get("name"):
                    item["name"] = part["name"]
                result.setdefault("tool_results", []).append(item)
        elif kind == "blob":
            modality = str(part.get("modality", "")).lower()
            mime = str(part.get("mime_type", "")).lower()
            if not modality and "/" in mime:
                modality = mime.split("/", 1)[0]
            modality = modality or "media"
            content_parts.append(f"[{modality} blob: {mime}]" if mime else f"[{modality} blob]")
            data = part.get("content", "")
            if data and modality in ("audio", "image"):
                result.setdefault(modality + "_parts", []).append({"mime_type": mime, "content": data})
            elif data:
                warning(warnings, "media_bytes_dropped")
        elif kind == "uri" and part.get("uri"):
            content_parts.append(f"[{part.get('modality') or 'media'}: {part['uri']}]")
        elif kind == "file" and part.get("file_id"):
            content_parts.append(f"[{part.get('modality') or 'media'} file: {part['file_id']}]")
        elif "content" in part:
            value = _content(part["content"])
            if value:
                content_parts.append(value)
    if content_parts and "content" not in result:
        result["content"] = "\n".join(content_parts)
    if len(result) == 1:
        warning(warnings, "invalid_parts" if parts else "message_malformed")
        result["content"] = ""
    return result


def _unwrap_with_text(raw: Any) -> Tuple[Any, str]:
    value = raw
    display = text(raw)
    for _ in range(4):
        if not isinstance(value, str):
            break
        decoded = load_json(value)
        if decoded is None:
            break
        if isinstance(decoded, str):
            display = decoded
        value = decoded
    return value, display


def _unwrap(raw: Any) -> Any:
    return _unwrap_with_text(raw)[0]


def _vendor_messages(raw: Any, role: str) -> List[Json]:
    value, display = _unwrap_with_text(raw)
    if isinstance(value, list) and value and all(isinstance(item, dict) for item in value):
        if any(any(key in item for key in ("role", "content", "parts", "tool_calls")) for item in value):
            return value
    if isinstance(value, dict) and any(key in value for key in ("role", "content", "parts", "tool_calls")):
        return [value]
    if value in (None, "", [], {}):
        return []
    if _contains_bytes(value):
        clean, _ = _scrub_bytes(value)
        return [{"role": role, "parts": [{"type": "text", "content": text(clean), "_dropped": True}]}]
    return [{"role": role, "content": display}]


def _truefoundry_messages(raw: Any, role: str, include_system: bool) -> List[Json]:
    value = _unwrap(raw)
    if not isinstance(value, dict):
        return _vendor_messages(raw, role)
    messages: List[Json] = []
    if role == "user":
        if include_system and value.get("system"):
            system = value["system"]
            messages.append({"role": "system", "content": system})
        content = value.get("messages", value.get("contents", value.get("input")))
        if isinstance(content, str):
            messages.append({"role": role, "content": content})
        elif isinstance(content, list):
            messages.extend(item if isinstance(item, dict) else {"role": role, "content": item} for item in content)
    else:
        for choice in value.get("choices", []):
            if isinstance(choice, dict):
                messages.append(choice.get("message", {"role": role, "content": choice.get("text", "")}))
        if not messages:
            content = value.get("output", value.get("content", value.get("candidates")))
            if isinstance(content, list):
                if content and all(isinstance(item, dict) and item.get("type") for item in content):
                    if any(item.get("type") == "message" for item in content):
                        messages.extend(item for item in content if isinstance(item, dict))
                    else:
                        messages.append({"role": role, "content": content})
                else:
                    messages.extend(item.get("content", item) for item in content if isinstance(item, dict))
    output = []
    for message in messages:
        if not isinstance(message, dict):
            continue
        if message.get("type") in ("function_call", "function_call_output"):
            output.append({"role": role, "parts": [_provider_part(message, set())]})
        elif "parts" in message and "role" not in message:
            output.append({"role": role, "content": message["parts"]})
        else:
            output.append(message)
    return output or _vendor_messages(raw, role)


def _indexed_messages(attrs: Json, prefix: str, openinference: bool, warnings: Set[str]) -> List[Json]:
    result = []
    for group in indexed(attrs, prefix):
        if not openinference:
            message: Json = {"role": group.get("role", "user"), "content": group.get("content", "")}
            tool_calls = indexed(group, "tool_calls.")
            if tool_calls:
                message["tool_calls"] = [
                    {
                        "id": item.get("id", ""),
                        "function": {"name": item.get("name", ""), "arguments": item.get("arguments")},
                    }
                    for item in tool_calls
                ]
        else:
            role = group.get("message.role", "user")
            parts: List[Json] = []
            if group.get("message.content"):
                parts.append({"type": "text", "content": group["message.content"]})
            for block in indexed(group, "message.contents."):
                for modality in ("image", "audio"):
                    url = block.get(f"message_content.{modality}.{modality}.url")
                    if url:
                        parts.append({"type": "uri", "uri": url, "modality": modality})
                if block.get("message_content.text"):
                    parts.append({"type": "text", "content": block["message_content.text"]})
            for tool in indexed(group, "message.tool_calls."):
                name = tool.get("tool_call.function.name", "")
                if not name:
                    warning(warnings, "tool_call_name_missing")
                parts.append(
                    {
                        "type": "tool_call",
                        "name": name,
                        "id": tool.get("tool_call.id", ""),
                        "arguments": tool.get("tool_call.function.arguments"),
                    }
                )
            if role == "tool" and group.get("message.tool_call_id"):
                parts = [
                    {
                        "type": "tool_result",
                        "id": group["message.tool_call_id"],
                        "response": group.get("message.content", ""),
                    }
                ]
            message = {"role": role, "parts": parts}
        result.append(message)
    return result


def _event_messages(events: Any, warnings: Set[str]) -> Tuple[Any, Any, Any]:
    if isinstance(events, str):
        events = load_json(events, warnings, "failed_to_parse_span_events")
    fields: Json = {}
    legacy: Json = {"system": [], "input": [], "output": []}
    if events is None:
        return "", "", ""
    if not isinstance(events, list):
        warning(warnings, "failed_to_parse_span_events")
        return "", "", ""
    for event in events:
        if not isinstance(event, dict):
            warning(warnings, "failed_to_parse_span_events")
            continue
        attrs = attributes(event.get("attributes", []))
        name = event.get("name", "")
        if name == "gen_ai.client.inference.operation.details":
            for key in ("system_instructions", "input.messages", "output.messages"):
                if attrs.get("gen_ai." + key):
                    fields[key] = attrs["gen_ai." + key]
        elif name in (
            "gen_ai.system.message",
            "gen_ai.user.message",
            "gen_ai.assistant.message",
            "gen_ai.tool.message",
            "gen_ai.choice",
        ):
            role = "assistant" if name == "gen_ai.choice" else name.split(".")[1]
            message = attrs.get("message", attrs)
            if name == "gen_ai.choice" and isinstance(message, str):
                message = _unwrap(message)
            if not isinstance(message, dict):
                message = {"content": message}
            message = dict(message)
            message.setdefault("role", role)
            if role == "tool" and message.get("id"):
                message["tool_call_id"] = message["id"]
            side = "system" if role == "system" else "output" if name == "gen_ai.choice" else "input"
            legacy[side].append(message)
    return (
        fields.get("system_instructions", legacy["system"]),
        fields.get("input.messages", legacy["input"]),
        fields.get("output.messages", legacy["output"]),
    )


def _selected_messages(span: SourceSpan, warnings: Set[str]) -> Tuple[Any, Any, Any, List[bool]]:
    attrs = span.attrs
    selected = [
        attrs.get("gen_ai.system_instructions", ""),
        attrs.get("gen_ai.input.messages", ""),
        attrs.get("gen_ai.output.messages", ""),
    ]
    raw = [False, False]
    for events in (attrs.get("events", []), span.raw.get("events", [])):
        if not all(selected):
            fallback = _event_messages(events, warnings)
            selected = [value or fallback[index] for index, value in enumerate(selected)]
    for side, role in enumerate(("user", "assistant")):
        index = side + 1
        if not selected[index]:
            selected[index] = _indexed_messages(
                attrs, "gen_ai.prompt." if side == 0 else "gen_ai.completion.", False, warnings
            )
        if not selected[index] and attrs.get("langfuse.observation." + ("input" if side == 0 else "output")):
            selected[index] = _vendor_messages(
                attrs["langfuse.observation." + ("input" if side == 0 else "output")], role
            )
            raw[side] = True
        tfy = attrs.get("tfy.input" if side == 0 else "tfy.output")
        if not selected[index] and tfy:
            selected[index] = _truefoundry_messages(tfy, role, not bool(selected[0]))
            raw[side] = True
        if not selected[index]:
            oi = _indexed_messages(
                attrs, "llm.input_messages." if side == 0 else "llm.output_messages.", True, warnings
            )
            audio_prefix = "input.audio." if side == 0 else "output.audio."
            parts = []
            if attrs.get(audio_prefix + "url"):
                parts.append({"type": "uri", "modality": "audio", "uri": attrs[audio_prefix + "url"]})
            if attrs.get(audio_prefix + "transcript"):
                parts.append({"type": "text", "content": attrs[audio_prefix + "transcript"]})
            if parts:
                if oi and oi[-1].get("role") == role:
                    oi[-1].setdefault("parts", []).extend(parts)
                else:
                    oi.append({"role": role, "parts": parts})
            selected[index] = oi or _vendor_messages(
                attrs.get("input.value" if side == 0 else "output.value", ""), role
            )
            raw[side] = bool(selected[index])
    return selected[0], selected[1], selected[2], raw


def _parse_messages(value: Any, side: str, raw: bool, warnings: Set[str]) -> List[Json]:
    if not value:
        return []
    decoded = load_json(value)
    if not isinstance(decoded, list) or not all(item is None or isinstance(item, dict) for item in decoded):
        if not raw:
            warning(warnings, side + "_malformed")
        return [{"role": "user" if side == "input" else "assistant", "content": text(value)}]
    return [normalize_message(item or {}, "user", warnings) for item in decoded]


def _documents(raw: Any, warnings: Set[str]) -> List[Json]:
    value = _unwrap(raw)
    if isinstance(value, dict):
        value = value.get("documents", value.get("results", [value]))
    if not isinstance(value, list):
        return []
    result = []
    for item in value:
        if isinstance(item, str):
            result.append({"text": item})
        elif isinstance(item, dict):
            document: Json = {}
            for target, keys in (
                ("text", ("text", "content", "page_content", "document.content")),
                ("id", ("id", "document.id")),
                ("name", ("name",)),
                ("score", ("score", "document.score")),
            ):
                for key in keys:
                    if key in item:
                        value = item[key]
                        if target == "score":
                            try:
                                value = float(value)
                            except (ValueError, TypeError):
                                warning(warnings, "failed_to_parse_document_score")
                                continue
                        document[target] = value
                        break
            if "metadata" in item or "document.metadata" in item:
                metadata = item.get("metadata", item.get("document.metadata"))
                metadata = load_json(metadata)
                if isinstance(metadata, dict):
                    document["metadata"] = metadata
                else:
                    warning(warnings, "document_metadata_malformed")
            if document:
                result.append(document)
    return result


def map_io(span: SourceSpan, kind: str, warnings: Set[str]) -> Json:
    attrs = span.attrs
    has_io = bool(span.raw.get("events")) or any(
        key
        in (
            "events",
            "gen_ai.input.messages",
            "gen_ai.output.messages",
            "gen_ai.system_instructions",
            "gen_ai.tool.call.arguments",
            "gen_ai.tool.call.result",
            "input.value",
            "output.value",
            "tfy.input",
            "tfy.output",
            "ai.prompt.messages",
            "ai.response.text",
            "ai.response.object",
            "ai.response.toolCalls",
            "langfuse.observation.input",
            "langfuse.observation.output",
        )
        or key.startswith(
            (
                "gen_ai.prompt.",
                "gen_ai.completion.",
                "llm.input_messages.",
                "llm.output_messages.",
                "embedding.embeddings.",
                "retrieval.documents.",
                "input.audio.",
                "output.audio.",
            )
        )
        for key in attrs
    )
    if not has_io:
        return {}
    if kind in ("tool", "agent", "workflow", "step") and (
        attrs.get("gen_ai.tool.call.arguments") or attrs.get("gen_ai.tool.call.result")
    ):
        return {
            "input": {"value": text(attrs.get("gen_ai.tool.call.arguments", ""))},
            "output": {"value": text(attrs.get("gen_ai.tool.call.result", ""))},
        }
    system, prompts, completions, raw = _selected_messages(span, warnings)
    if kind == "embedding":
        docs = []
        candidates = [attrs.get("gen_ai.input.messages")]
        candidates.extend(
            _event_messages(events, warnings)[1] for events in (attrs.get("events", []), span.raw.get("events", []))
        )
        candidates.append(_indexed_messages(attrs, "gen_ai.prompt.", False, warnings))
        for source in candidates:
            parsed = load_json(source)
            if isinstance(parsed, list):
                docs = [
                    {"text": item["content"]}
                    for item in parsed
                    if isinstance(item, dict) and isinstance(item.get("content"), str) and item["content"]
                ]
            elif source:
                warning(warnings, "embedding_input_malformed")
            if docs:
                break
        if not docs and attrs.get("langfuse.observation.input"):
            docs = _documents(attrs["langfuse.observation.input"], warnings)
        if not docs and attrs.get("tfy.input"):
            value = _unwrap(attrs["tfy.input"])
            value = value.get("input", attrs["tfy.input"]) if isinstance(value, dict) else value
            values = value if isinstance(value, list) else [value]
            docs = [{"text": item} for item in values if isinstance(item, str) and item]
        if not docs:
            docs = [
                {"text": item["embedding.text"]}
                for item in indexed(attrs, "embedding.embeddings.")
                if item.get("embedding.text")
            ]
        if docs:
            warnings.discard("otel_warning_embedding_input_malformed")
        elif "otel_warning_embedding_input_malformed" not in warnings:
            warning(warnings, "embedding_input_missing")
        return {"input": {"documents": docs}, "output": {"value": f"[{len(docs)} embedding(s) returned]"}}
    if kind == "retrieval":
        if attrs.get("langfuse.observation.output"):
            docs = _documents(attrs["langfuse.observation.output"], warnings)
            query = attrs.get("langfuse.observation.input", "")
        else:
            docs = _documents(indexed(attrs, "retrieval.documents."), warnings)
            query = attrs.get("input.value", "")
        if docs or query:
            return {"input": {"value": text(query)}, "output": {"documents": docs}}
    if kind == "llm" and attrs.get("ai.operationId"):
        if not prompts and attrs.get("ai.prompt.messages"):
            prompts = _vendor_messages(attrs["ai.prompt.messages"], "user")
            raw[0] = True
        if not completions:
            parts: List[Json] = []
            value = attrs.get("ai.response.text", attrs.get("ai.response.object"))
            if value:
                parts.append({"type": "text", "content": value})
            calls = _unwrap(attrs.get("ai.response.toolCalls", []))
            if isinstance(calls, list):
                parts.extend(
                    _provider_part(dict(call, type="tool-call"), warnings) for call in calls if isinstance(call, dict)
                )
            if parts:
                completions = [{"role": "assistant", "parts": parts}]
    result: Json = {}
    instructions = _unwrap(system)
    if isinstance(instructions, list):
        instructions = [
            {"role": "system", "content": item["content"]}
            for item in instructions
            if isinstance(item, dict) and isinstance(item.get("content"), str)
        ]
    else:
        instructions = [{"role": "system", "content": text(system)}] if system else []
    for side, value, is_raw, default_role in (
        ("input", prompts, raw[0], "user"),
        ("output", completions, raw[1], "assistant"),
    ):
        messages = _parse_messages(value, side, is_raw, warnings)
        if side == "input":
            if attrs.get("gen_ai.system_instructions"):
                messages = [item for item in messages if item.get("role") != "system"]
            messages = instructions + messages
        if kind == "llm":
            result[side] = {"messages": messages}
            continue
        vendor_raw = span.first(
            "input.value" if side == "input" else "output.value", "langfuse.observation." + side, "tfy." + side
        )
        if (
            vendor_raw
            and not _contains_bytes(_unwrap(vendor_raw))
            and not isinstance(_unwrap(vendor_raw), list)
            and not instructions
        ):
            scalar = text(vendor_raw)
        elif (
            kind in ("agent", "workflow", "step")
            and len(messages) == 1
            and messages[0].get("role") != "system"
            and set(messages[0]) <= {"role", "content"}
        ):
            scalar = messages[0].get("content", "")
        else:
            scalar_messages = [
                {key: item for key, item in message.items() if key not in ("audio_parts", "image_parts")}
                for message in messages
            ]
            scalar = text(scalar_messages) if messages else ""
        result[side] = {"value": scalar}
        if any(message.get("audio_parts") or message.get("image_parts") for message in messages):
            result[side]["messages"] = messages
    return result
