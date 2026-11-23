"""Map OTel attributes to LLMObs kinds, metadata, tags, usage, and costs.

Estimated cost metrics use nanodollars; explicit cost overrides use USD.
"""

import math
import re
from typing import Any
from typing import Dict
from typing import Optional
from typing import Set
from urllib.parse import urlsplit

from ._messages import map_io
from ._model import Json
from ._model import SourceSpan
from ._model import attributes
from ._model import load_json
from ._model import text
from ._model import warning


TOKEN_KEYS = {
    "gen_ai.usage.input_tokens": "input_tokens",
    "gen_ai.usage.output_tokens": "output_tokens",
    "gen_ai.usage.prompt_tokens": "prompt_tokens",
    "gen_ai.usage.completion_tokens": "completion_tokens",
    "gen_ai.usage.total_tokens": "total_tokens",
    "gen_ai.usage.cache_read.input_tokens": "cache_read_input_tokens",
    "gen_ai.usage.cache_creation.input_tokens": "cache_write_input_tokens",
    "gen_ai.usage.reasoning.output_tokens": "reasoning_output_tokens",
    "gen_ai.usage.non_cached_input_tokens": "non_cached_input_tokens",
    "gen_ai.usage.cache_read_input_tokens": "cache_read_input_tokens",
    "gen_ai.usage.cache_write_input_tokens": "cache_write_input_tokens",
    "llm.token_count.prompt": "prompt_tokens",
    "llm.token_count.completion": "completion_tokens",
    "llm.token_count.total": "total_tokens",
    "llm.token_count.prompt_details.cache_read": "cache_read_input_tokens",
    "llm.token_count.prompt_details.cache_write": "cache_write_input_tokens",
    "llm.token_count.completion_details.reasoning": "reasoning_output_tokens",
    "llm.usage.total_tokens": "total_tokens",
}
COST_KEYS = {
    "gen_ai.cost.estimated_total": "estimated_total_cost",
    "gen_ai.cost.estimated_input": "estimated_input_cost",
    "gen_ai.cost.estimated_output": "estimated_output_cost",
    "gen_ai.cost.estimated_cache_read_input": "estimated_cache_read_input_cost",
    "gen_ai.cost.estimated_cache_write_input": "estimated_cache_write_input_cost",
    "gen_ai.cost.estimated_non_cached_input": "estimated_non_cached_input_cost",
    "gen_ai.cost.estimated_reasoning_output": "estimated_reasoning_output_cost",
}
USD_COST_KEYS = {
    "gen_ai.usage.cost.amount": "total_cost",
    "gen_ai.usage.cost": "total_cost",
    "gen_ai.cost.total_cost": "total_cost",
    "gen_ai.cost.input_cost": "input_cost",
    "gen_ai.cost.output_cost": "output_cost",
    "llm.cost.total": "total_cost",
    "llm.cost.prompt": "input_cost",
    "llm.cost.completion": "output_cost",
    "llm.cost.prompt_details.input": "non_cached_input_cost",
    "llm.cost.prompt_details.cache_read": "cache_read_input_cost",
    "llm.cost.prompt_details.cache_write": "cache_write_input_cost",
    "llm.cost.completion_details.reasoning": "reasoning_output_cost",
}
PARAMS = ("seed", "frequency_penalty", "max_tokens", "stop_sequences", "temperature", "top_k", "top_p", "choice.count")
SESSION_KEYS = ("gen_ai.conversation.id", "langfuse.session.id", "session.id", "tfy.request.conversation_id")
RESERVED = {"model_name", "model_provider"}

_KINDS = {
    **dict.fromkeys(
        ("generate_content", "chat", "text_completion", "completion", "generation", "llm", "chatcompletion", "model"),
        "llm",
    ),
    **dict.fromkeys(("embeddings", "embedding"), "embedding"),
    **dict.fromkeys(("execute_tool", "tool", "mcp"), "tool"),
    **dict.fromkeys(("invoke_agent", "create_agent", "agent", "agentresponse"), "agent"),
    **dict.fromkeys(("step", "trajectory.step"), "step"),
    **dict.fromkeys(("retriever", "retrieval"), "retrieval"),
}
_LITELLM = {
    **dict.fromkeys(
        (
            "acompletion",
            "atext_completion",
            "responses",
            "aresponses",
            "anthropic_messages",
            "aanthropic_messages",
            "agenerate_content",
            "generate_content_stream",
            "agenerate_content_stream",
        ),
        "llm",
    ),
    "aembedding": "embedding",
}
_VERCEL = {
    "ai.generateText.doGenerate",
    "ai.streamText.doStream",
    "ai.generateObject.doGenerate",
    "ai.streamObject.doStream",
}


def relevant(span: SourceSpan) -> bool:
    return any(key.startswith("gen_ai.") for key in span.attrs) or bool(
        span.first("openinference.span.kind", "langfuse.observation.type", "tfy.span_type")
    )


def sdk_owned(span: SourceSpan) -> bool:
    return (
        "_dd.llmobs.enabled" in span.attrs
        or bool(span.attrs.get("_dd.llmobs.artificial_gen_ai_tags"))
        or str(span.attrs.get("_dd.llmobs.submitted", "")) == "1"
    )


def span_kind(span: SourceSpan, warnings: Set[str]) -> str:
    operation = span.first(
        "gen_ai.operation.name",
        "langfuse.observation.type",
        "openinference.span.kind",
        "tfy.span_type",
        "llm.request.type",
    )
    if not operation:
        warning(warnings, "operation_missing")
    return _KINDS.get(str(operation).lower(), "workflow")


def inferred_kind(span: SourceSpan) -> str:
    """Return a framework match, or 'generic' for the conservative generic rule."""
    attrs = span.attrs
    if attrs.get("otel.library.name") == "litellm" or span.raw.get("name") == "litellm_request":
        return _LITELLM.get(text(span.first("gen_ai.operation.name", "llm.request.type")), "")
    if text(attrs.get("ai.operationId")) in _VERCEL:
        return "llm"
    if attrs.get("gen_ai.operation.name") == "call_llm" or (
        attrs.get("gen_ai.system") == "gcp.vertex.agent"
        and attrs.get("gen_ai.request.model")
        and not attrs.get("gen_ai.tool.name")
    ):
        return "llm"
    if attrs.get("logfire.msg_template") == "Chat completion with {gen_ai.request.model!r}":
        return "llm"
    excluded = (
        "gen_ai.operation.name",
        "llm.request.type",
        "openinference.span.kind",
        "langfuse.observation.type",
        "tfy.span_type",
        "agentops.span.kind",
        "traceloop.span.kind",
        "gen_ai.tool.name",
        "gen_ai.tool.call.id",
        "gen_ai.agent.name",
        "gen_ai.tool.type",
        "gen_ai.tool.call.arguments",
        "gen_ai.tool.call.result",
    )
    if any(attrs.get(key) for key in excluded) or not span.first("gen_ai.request.model", "gen_ai.response.model"):
        return ""
    kind = span.raw.get("kind")
    if kind in ("SPAN_KIND_SERVER", "SPAN_KIND_CONSUMER", 2, 5):
        return ""
    if kind not in ("SPAN_KIND_CLIENT", 3) and not span.first("gen_ai.response.id", "gen_ai.response.finish_reasons"):
        return ""
    usage = token_usage(span, set())
    return "generic" if usage.get("output_tokens", usage.get("completion_tokens", 0)) > 0 else ""


def _number(value: Any, warnings: Set[str], category: str, zero: bool = False) -> Optional[Any]:
    try:
        if isinstance(value, bool):
            raise ValueError
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        warning(warnings, category + "_unparseable")
        return None
    if not math.isfinite(number) or number < 0:
        warning(warnings, category + "_invalid")
        return None
    if number == 0 and not zero:
        return None
    return int(number) if number.is_integer() else number


def token_usage(span: SourceSpan, warnings: Set[str]) -> Json:
    result: Json = {}
    for source, target in TOKEN_KEYS.items():
        if source in span.attrs:
            number = _number(span.attrs[source], warnings, "token_usage", zero=target == "non_cached_input_tokens")
            if number is not None:
                result.setdefault(target, number)
    raw = span.attrs.get("langfuse.observation.usage_details")
    if raw:
        usage = load_json(raw, warnings, "token_usage_unparseable")
        if isinstance(usage, dict):
            aliases = {
                "input": "input_tokens",
                "output": "output_tokens",
                "total": "total_tokens",
                "cache_creation_input_tokens": "cache_write_input_tokens",
                "cached_tokens": "cache_read_input_tokens",
                "reasoning_tokens": "reasoning_output_tokens",
            }
            for key, value in usage.items():
                target = aliases.get(key, key)
                if target in set(TOKEN_KEYS.values()) and target not in result:
                    number = _number(value, warnings, "token_usage")
                    if number is not None:
                        result[target] = number
    for suffix, target in (
        ("input_tokens", "input_tokens"),
        ("output_tokens", "output_tokens"),
        ("cache_read_input_tokens", "cache_read_input_tokens"),
        ("cache_creation_input_tokens", "cache_write_input_tokens"),
    ):
        source = "tfy.model.metric." + suffix
        if source in span.attrs and target not in result:
            number = _number(span.attrs[source], warnings, "token_usage")
            if number is not None:
                result[target] = number
    return result


def comparable_usage(usage: Json, remove_redundant_total: bool = True) -> Json:
    result = dict(usage)
    for alias, canonical in (("prompt_tokens", "input_tokens"), ("completion_tokens", "output_tokens")):
        if alias in result and (canonical not in result or result[canonical] == result[alias]):
            result[canonical] = result.pop(alias)
    if (
        remove_redundant_total
        and "input_tokens" in result
        and "output_tokens" in result
        and result.get("total_tokens") == result["input_tokens"] + result["output_tokens"]
    ):
        result.pop("total_tokens", None)
    return result


def cost_metrics(span: SourceSpan, warnings: Set[str]) -> Json:
    result: Json = {}
    for source, target in COST_KEYS.items():
        if source in span.attrs:
            number = _number(span.attrs[source], warnings, "cost_metrics", zero=True)
            if number is not None:
                result[target] = number
    source = "tfy.model.metric.cost_in_usd"
    if source in span.attrs and "estimated_total_cost" not in result:
        number = _number(span.attrs[source], warnings, "cost_metrics", zero=True)
        if number is not None:
            result["estimated_total_cost"] = number * 1_000_000_000
    for source, target in USD_COST_KEYS.items():
        if source not in span.attrs:
            continue
        currency = span.attrs.get("gen_ai.usage.cost.currency")
        if ("gen_ai.usage.cost.currency" in span.attrs or source.endswith(".amount")) and currency != "USD":
            warning(warnings, "cost_currency_invalid")
            continue
        number = _number(span.attrs[source], warnings, "cost_metrics", zero=True)
        if number is not None:
            if number * 1_000_000_000 >= 2**63:
                warning(warnings, "cost_metrics_invalid")
            else:
                result.setdefault(target, number)
    return result


def _truefoundry_provider(span: SourceSpan) -> str:
    provider = str(span.attrs.get("tfy.model.provider_integration_type", "")).strip().lower()
    if provider:
        return {
            "aws-bedrock": "aws.bedrock",
            "azure-open-ai": "azure.ai.openai",
            "azure-openai": "azure.ai.openai",
            "google-vertex": "gcp.vertex_ai",
            "google-vertex-ai": "gcp.vertex_ai",
            "google-gemini": "google",
            "mistral-ai": "mistral",
            "together-ai": "together_ai",
        }.get(provider, provider)
    try:
        host = urlsplit(str(span.attrs.get("tfy.model.request_url", ""))).hostname or ""
    except ValueError:
        return ""
    hosts = {
        "api.openai.com": "openai",
        "api.anthropic.com": "anthropic",
        "generativelanguage.googleapis.com": "google",
        "api.mistral.ai": "mistral",
        "api.cohere.com": "cohere",
        "api.cohere.ai": "cohere",
        "api.groq.com": "groq",
        "api.deepseek.com": "deepseek",
        "api.x.ai": "xai",
        "openai.azure.com": "azure.ai.openai",
        "services.ai.azure.com": "azure.ai.openai",
    }
    for suffix, name in hosts.items():
        if host == suffix or host.endswith("." + suffix):
            return name
    if re.fullmatch(
        r"(?:bedrock-runtime(?:-fips)?\.[a-z0-9-]+\.amazonaws\.com(?:\.cn)?|bedrock-mantle\.[a-z0-9-]+\.api\.aws)", host
    ):
        return "aws.bedrock"
    if re.fullmatch(r"(?:[a-z0-9-]+-)?aiplatform\.googleapis\.com", host):
        return "gcp.vertex_ai"
    return "google" if host.endswith(".googleapis.com") else ""


def _model_info(span: SourceSpan, kind: str, warnings: Set[str]) -> Json:
    provider = span.first(
        "gen_ai.provider.name",
        "gen_ai.system",
        "langfuse.observation.metadata.ls_provider",
        "llm.provider",
        "llm.system",
    ) or _truefoundry_provider(span)
    model = span.first(
        "gen_ai.response.model",
        "gen_ai.request.model",
        "langfuse.observation.model.name",
        "llm.model_name",
        "embedding.model_name",
        "tfy.model.provider_model_name",
        "tfy.model.name",
        "tfy.request.model_name",
    )
    if provider == "strands-agents" and span.attrs.get("gen_ai.request.model"):
        composite = str(span.attrs["gen_ai.request.model"])
        match = re.match(
            r"^(?:[a-z]{2}(?:-[a-z]+-\d)?\.)?(ai21|amazon|anthropic|cohere|meta|stability|openai|google)\.(.+)$",
            composite,
        )
        if match:
            provider, model = match.groups()
        else:
            warning(warnings, "strands_model_malformed")
    provider, model = text(provider), text(model)
    needs_model = kind in ("llm", "embedding") or span.attrs.get("openinference.span.kind") in ("LLM", "EMBEDDING")
    result = {}
    if needs_model and not provider:
        if (
            span.attrs.get("openinference.span.kind") != "EMBEDDING"
            and str(span.attrs.get("langfuse.observation.type", "")).lower() != "embedding"
        ):
            warning(warnings, "missing_model_provider")
        provider = "unknown"
    if needs_model and not model:
        warning(warnings, "missing_model_name")
        model = "unknown"
    if provider:
        result["model_provider"] = provider
    if model:
        result["model_name"] = model
    return result


def _merge_metadata(target: Json, raw: Any, warnings: Set[str], report: bool = True) -> None:
    if not raw:
        return
    value = load_json(raw, warnings if report else None)
    if isinstance(value, dict):
        target.update({key: item for key, item in value.items() if key not in RESERVED})
    elif report:
        warning(warnings, "params_malformed")


def _metadata(span: SourceSpan, meta: Json, warnings: Set[str]) -> None:
    attrs = span.attrs
    metadata = meta["metadata"]
    for target, keys in (
        ("tool_id", ("gen_ai.tool.call.id", "tool.id")),
        ("tool_description", ("gen_ai.tool.description", "tool.description")),
        ("tool_type", ("gen_ai.tool.type",)),
        ("tool_parameters", ("tool.parameters",)),
        ("guardrail_result", ("tfy.guardrail.result",)),
        ("triggered_guardrails", ("tfy.triggered_guardrail_fqns",)),
        ("mcp_method", ("tfy.mcp_server.method",)),
        ("created_by_subject", ("tfy.request.created_by_subject",)),
    ):
        value = span.first(*keys)
        if value != "":
            metadata[target] = value
    reasons = attrs.get("gen_ai.response.finish_reasons")
    if reasons:
        if isinstance(reasons, list):
            metadata["finish_reasons"] = ",".join(str(item) for item in reasons)
        else:
            matches = re.findall(r'string_value:\s*"([^"]*)"', str(reasons))
            if matches:
                metadata["finish_reasons"] = ",".join(matches)
    for param in PARAMS:
        key = "gen_ai.request." + param
        if key in attrs:
            metadata[param] = attrs[key]
    definitions = attrs.get("gen_ai.tool.definitions")
    if definitions:
        value = load_json(definitions, warnings, "tool_definitions_malformed")
        if not isinstance(value, list):
            warning(warnings, "tool_definitions_malformed")
        else:
            tools = []
            for item in value:
                if not isinstance(item, dict) or not isinstance(item.get("name"), str) or not item["name"]:
                    warning(warnings, "tool_definition_entry_malformed")
                    continue
                tool = {"name": item["name"]}
                if isinstance(item.get("description"), str):
                    tool["description"] = item["description"]
                schema = item.get("schema", item.get("parameters"))
                if isinstance(schema, dict):
                    tool["schema"] = schema
                elif schema is not None:
                    warning(warnings, "tool_definition_entry_malformed")
                tools.append(tool)
            if tools:
                meta["tool_definitions"] = tools
    _merge_metadata(metadata, attrs.get("langfuse.observation.model.parameters"), warnings)
    if attrs.get("langfuse.observation.type"):
        for prefix in ("langfuse.trace.metadata.", "langfuse.observation.metadata."):
            metadata.update(
                {
                    key[len(prefix) :]: value
                    for key, value in attrs.items()
                    if key.startswith(prefix) and key[len(prefix) :] not in RESERVED
                }
            )
    if attrs.get("tfy.span_type"):
        prefix = "tfy.request.metadata."
        metadata.update(
            {
                key[len(prefix) :]: value
                for key, value in attrs.items()
                if key.startswith(prefix) and key[len(prefix) :] not in RESERVED
            }
        )
        _merge_metadata(metadata, attrs.get("tfy.request.metadata"), warnings)
    if attrs.get("openinference.span.kind"):
        for key in ("llm.invocation_parameters", "metadata"):
            _merge_metadata(metadata, attrs.get(key), warnings)
    _merge_metadata(metadata, attrs.get("_dd.ml_obs.metadata"), warnings, report=False)
    raw_prompt = attrs.get("_dd.ml_obs.prompt_tracking")
    if raw_prompt:
        prompt = load_json(raw_prompt)
        if isinstance(prompt, dict) and (
            isinstance(prompt.get("template"), str)
            and prompt["template"]
            or isinstance(prompt.get("chat_template"), list)
            and prompt["chat_template"]
        ):
            if not prompt.get("id"):
                prompt["id"] = prompt.get("name") or meta["ml_app"] + "_unnamed-prompt"
            for key, target in (
                ("rag_context_variables", "_dd_context_variable_keys"),
                ("rag_query_variables", "_dd_query_variable_keys"),
            ):
                if key in prompt:
                    prompt[target] = prompt.pop(key)
            meta.setdefault("input", {})["prompt"] = prompt


def _tags(span: SourceSpan, ml_app: str, session: str) -> Any:
    tags = {"service:" + span.service, "ml_app:" + ml_app, "source:otel"}
    environment = span.first("env", "deployment.environment.name", "deployment.environment")
    if environment:
        tags.add("env:" + text(environment))
    aliases = {"javascript": "nodejs", "js": "nodejs", "jvm": "java", ".net": "dotnet", "golang": "go", "php56": "php"}
    canonical = {
        "cpp",
        "dotnet",
        "erlang",
        "go",
        "java",
        "kotlin",
        "nodejs",
        "php",
        "python",
        "ruby",
        "rust",
        "swift",
        "webjs",
    }
    language = ""
    for key in ("language", "telemetry.sdk.language"):
        candidate = text(span.attrs.get(key)).strip().lower()
        candidate = aliases.get(candidate, candidate)
        if candidate in canonical:
            language = candidate
            break
    if language:
        tags.add("language:" + language)
    if session:
        tags.update(("session_id:" + session, "conversation_id:" + session))
    user = span.first("user.id", "langfuse.user.id")
    if user:
        tags.add("user_id:" + text(user))
    for key in ("tag.tags", "langfuse.trace.tags"):
        value = span.attrs.get(key)
        values = value if isinstance(value, list) else load_json(value)
        if isinstance(values, list):
            tags.update(item for item in values if isinstance(item, str) and not item.startswith("source:"))
    skipped = (
        set(TOKEN_KEYS)
        | set(COST_KEYS)
        | set(USD_COST_KEYS)
        | {
            "ddtags",
            "events",
            "error.message",
            "error.stack",
            "input.value",
            "output.value",
            "document.content",
            "embedding.text",
            "audio.transcript",
            "input.audio.url",
            "input.audio.transcript",
            "output.audio.url",
            "output.audio.transcript",
            "tool_call.function.arguments",
            "langfuse.observation.input",
            "langfuse.observation.output",
            "langfuse.observation.model.name",
            "langfuse.observation.model.parameters",
            "langfuse.observation.usage_details",
            "langfuse.observation.cost_details",
            "langfuse.observation.completion_start_time",
            "langfuse.trace.input",
            "langfuse.trace.output",
            "langfuse.trace.metadata",
            "langfuse.trace.tags",
            "metadata",
            "tag.tags",
            "tool.parameters",
            "tfy.input",
            "tfy.output",
            "tfy.input_short_hand",
            "tfy.prompt_variables",
            "tfy.request.metadata",
            "tfy.request.created_by_subject_teams",
            "source",
            "language",
            "ai.prompt",
            "ai.prompt.messages",
            "ai.response.text",
            "ai.response.object",
            "ai.response.toolCalls",
        }
    )
    known_genai = {
        "operation.name",
        "provider.name",
        "system",
        "conversation.id",
        "tool.call.id",
        "tool.call.arguments",
        "tool.call.result",
        "tool.description",
        "tool.name",
        "tool.type",
        "tool.definitions",
        "system_instructions",
        "input.messages",
        "output.messages",
        "response.model",
        "response.finish_reasons",
        "request.model",
    } | {"request." + param for param in PARAMS}
    prefixes = (
        "_dd.",
        "llm.",
        "retrieval.",
        "embedding.",
        "reranker.",
        "langfuse.internal.",
        "langfuse.observation.metadata.",
        "langfuse.trace.metadata.",
        "tfy.model.metric.",
        "tfy.mcp_server.metric.",
        "tfy.guardrail.metric.",
        "tfy.request.metadata.",
        "gen_ai.prompt.",
        "gen_ai.completion.",
    )
    for key, value in span.attrs.items():
        genai_key = key[len("gen_ai.") :] if key.startswith("gen_ai.") else ""
        if key in skipped or key.startswith(prefixes) or genai_key in known_genai:
            continue
        rendered = text(value)
        if rendered and len(rendered.encode("utf-8")) <= 256:
            name = key[len("gen_ai.") :] if key.startswith("gen_ai.") else key
            tags.add(name + ":" + rendered)
    return sorted(tags)


def map_span(span: SourceSpan, kind: str, trace_id: str, parent_id: str, ml_app: str) -> Json:
    warnings: Set[str] = set()
    span_kind(span, warnings)
    session = text(span.first(*SESSION_KEYS))
    meta: Json = {"span": {"kind": kind}, "ml_app": ml_app, "metadata": {}}
    meta.update(map_io(span, kind, warnings))
    meta.update(_model_info(span, kind, warnings))
    _metadata(span, meta, warnings)
    for event in span.raw.get("events", []):
        if event.get("name") == "exception":
            values = attributes(event.get("attributes", []))
            for source, target in (
                ("exception.type", "error.type"),
                ("exception.message", "error.message"),
                ("exception.stacktrace", "error.stack"),
            ):
                if values.get(source):
                    meta[target] = values[source]
    for key in ("error.type", "error.message", "error.stack"):
        if span.attrs.get(key):
            meta[key] = span.attrs[key]
    error = span.raw.get("status", {}).get("code") in (2, "STATUS_CODE_ERROR")
    if error and span.raw.get("status", {}).get("message"):
        meta.setdefault("error.message", span.raw["status"]["message"])
    metrics = token_usage(span, warnings)
    metrics.update(cost_metrics(span, warnings))
    name = span.first("gen_ai.tool.name", "tool.name", "tfy.mcp_server.primitive_name")
    if kind == "agent" and span.attrs.get("gen_ai.agent.name"):
        name = span.attrs["gen_ai.agent.name"]
    if kind == "tool" and not name and str(span.attrs.get("langfuse.observation.type", "")).lower() != "tool":
        warning(warnings, "tool_span_name_missing")
    result: Json = {
        "trace_id": trace_id,
        "span_id": span.span_id,
        "parent_id": parent_id or "undefined",
        "ml_app": ml_app,
        "name": name or span.raw.get("name", ""),
        "start_ns": span.start,
        "duration": max(0, int(span.raw.get("end_time_unix_nano", span.start)) - span.start),
        "status": "error" if error else "ok",
        "error": int(error),
        "tags": _tags(span, ml_app, session),
        "meta": meta,
        "metrics": metrics,
        "apm_trace_id": span.trace_id,
        "_dd": {"apm_trace_id": span.trace_id},
    }
    if session:
        result["session_id"] = session
    if warnings:
        result["collection_errors"] = sorted(warnings)
    return result
