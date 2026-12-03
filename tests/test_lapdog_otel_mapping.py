import base64
import copy
import json
from pathlib import Path
import uuid

import pytest

from lapdog.otel import OTLPConverter


FIXTURES = json.loads((Path(__file__).parent / "fixtures/otel_llmobs_mapping.json").read_text())
TRACE = "1234567890abcdef1122334455667788"
CHAT = {"gen_ai.operation.name": "chat", "gen_ai.provider.name": "openai", "gen_ai.request.model": "model"}


def value(item):
    if isinstance(item, bool):
        return {"bool_value": item}
    if isinstance(item, int):
        return {"int_value": str(item)}
    if isinstance(item, float):
        return {"double_value": item}
    if isinstance(item, list):
        return {"array_value": {"values": [value(child) for child in item]}}
    if isinstance(item, dict):
        return {"kvlist_value": {"values": attrs(item)}}
    return {"string_value": item}


def attrs(items):
    return [{"key": key, "value": value(item)} for key, item in items.items()]


def b64(identifier, size):
    return base64.b64encode(int(identifier).to_bytes(size, "big")).decode()


def span(identifier=1, parent=0, attributes=None, name="chat", trace=TRACE, events=None, **extra):
    return {
        "trace_id": base64.b64encode(bytes.fromhex(trace)).decode(),
        "span_id": b64(identifier, 8),
        "parent_span_id": b64(parent, 8) if parent else "",
        "name": name,
        "start_time_unix_nano": str(1795445970703001000 + identifier),
        "end_time_unix_nano": str(1795445970703011000 + identifier),
        "kind": "SPAN_KIND_CLIENT",
        "attributes": attrs(CHAT if attributes is None else attributes),
        "events": events or [],
        **extra,
    }


def batch(*spans, scope="fixture", resource=None):
    return {
        "resource_spans": [
            {
                "resource": {
                    "attributes": attrs(resource or {"service.name": "app", "telemetry.sdk.language": "python"})
                },
                "scope_spans": [{"scope": {"name": scope}, "spans": list(spans)}],
            }
        ]
    }


def only(payload):
    result = OTLPConverter().convert(payload)
    assert len(result.spans) == 1
    return result.spans[0]


def subset(actual, expected):
    for key, item in expected.items():
        assert key in actual, key
        if isinstance(item, dict):
            subset(actual[key], item)
        else:
            assert actual[key] == item, (key, actual[key], item)


@pytest.mark.parametrize("case", FIXTURES["cases"], ids=lambda case: case["name"])
def test_mapping_fixtures(case):
    mapped = only(
        batch(
            span(attributes=case["attributes"], name=case.get("span_name", "chat")), scope=case.get("scope", "fixture")
        )
    )
    subset(mapped, case["expected"])
    assert mapped["span_id"] == "1"
    assert mapped["parent_id"] == "undefined"
    assert mapped["apm_trace_id"] == TRACE
    assert mapped["start_ns"] == 1795445970703001001
    assert mapped["duration"] == 10000
    assert "source:otel" in mapped["tags"]


def test_transport_independent_input_is_not_modified():
    payload = batch(span())
    original = copy.deepcopy(payload)
    converter = OTLPConverter()
    first = converter.convert(payload)
    assert payload == original
    first.spans[0]["meta"]["model_name"] = "caller edit"
    assert converter.convert(payload).spans == []
    assert converter.convert(payload).updates == []


def test_only_llm_related_spans_are_converted():
    result = OTLPConverter().convert(batch(span(attributes={"http.method": "GET"})))
    assert result.spans == []


@pytest.mark.parametrize(
    "marker,value",
    [
        ("_dd.llmobs.enabled", 0),
        ("_dd.llmobs.enabled", 1),
        ("_dd.llmobs.artificial_gen_ai_tags", "true"),
        ("_dd.llmobs.artificial_gen_ai_tags", "false"),
        ("_dd.llmobs.artificial_gen_ai_tags", False),
    ],
)
def test_sdk_owned_spans_are_skipped(marker, value):
    assert OTLPConverter().convert(batch(span(attributes={**CHAT, marker: value}))).spans == []


@pytest.mark.parametrize("value", [None, ""])
def test_empty_artificial_marker_does_not_establish_sdk_ownership(value):
    mapped = only(batch(span(attributes={**CHAT, "_dd.llmobs.artificial_gen_ai_tags": value})))
    assert mapped["meta"]["span"]["kind"] == "llm"


def test_submitted_marker_does_not_drop_an_explicit_llm_span():
    mapped = only(batch(span(attributes={**CHAT, "_dd.llmobs.submitted": "1"})))
    assert mapped["meta"]["span"]["kind"] == "llm"


@pytest.mark.parametrize("on_other_span", [False, True])
def test_submitted_marker_suppresses_generic_llm_inference(on_other_span):
    attributes = {"gen_ai.request.model": "model", "gen_ai.usage.output_tokens": 3}
    marker = {"_dd.llmobs.submitted": "1"}
    spans = [span(1, attributes=attributes if on_other_span else {**attributes, **marker})]
    if on_other_span:
        spans.append(span(2, attributes={"http.request.method": "GET", **marker}))
    mapped = only(batch(*spans))
    assert mapped["meta"]["span"]["kind"] == "workflow"


@pytest.mark.parametrize("side", ["input", "output"])
@pytest.mark.parametrize("role", [123, None, True, [], {}])
def test_non_string_message_roles_default_to_user(side, role):
    messages = [{"role": role, "content": "hello"}]
    mapped = only(batch(span(attributes={**CHAT, f"gen_ai.{side}.messages": json.dumps(messages)})))
    assert mapped["meta"][side]["messages"] == [{"role": "user", "content": "hello"}]


@pytest.mark.parametrize("role", ["", "user", "assistant", "system", "tool", "custom"])
def test_string_message_roles_are_preserved(role):
    messages = [{"role": role, "content": "hello"}]
    mapped = only(batch(span(attributes={**CHAT, "gen_ai.input.messages": json.dumps(messages)})))
    assert mapped["meta"]["input"]["messages"] == messages


def test_event_precedence_and_legacy_fallback():
    legacy = [
        {"name": "gen_ai.user.message", "attributes": attrs({"content": "legacy input"})},
        {"name": "gen_ai.choice", "attributes": attrs({"message": '{"role":"assistant","content":"legacy output"}'})},
    ]
    current = [
        {
            "name": "gen_ai.client.inference.operation.details",
            "attributes": attrs({"gen_ai.input.messages": '[{"role":"user","content":"event input"}]'}),
        }
    ]
    source = span(
        attributes={**CHAT, "gen_ai.input.messages": '[{"role":"user","content":"direct input"}]'},
        events=current + legacy,
    )
    mapped = only(batch(source))
    assert mapped["meta"]["input"]["messages"] == [{"role": "user", "content": "direct input"}]
    assert mapped["meta"]["output"]["messages"] == [{"role": "assistant", "content": "legacy output"}]
    source["attributes"] = attrs(CHAT)
    mapped = only(batch(source))
    assert mapped["meta"]["input"]["messages"][0]["content"] == "event input"


def test_meta_events_precede_native_span_events():
    def event(message):
        return [
            {
                "name": "gen_ai.client.inference.operation.details",
                "attributes": attrs({"gen_ai.input.messages": json.dumps([{"role": "user", "content": message}])}),
            }
        ]

    mapped = only(batch(span(attributes={**CHAT, "events": json.dumps(event("meta"))}, events=event("native"))))
    assert mapped["meta"]["input"]["messages"][0]["content"] == "meta"


def test_system_instructions_and_multiple_roles_are_preserved():
    mapped = only(
        batch(
            span(
                attributes={
                    **CHAT,
                    "gen_ai.system_instructions": '[{"content":"system"}]',
                    "gen_ai.input.messages": '[{"role":"system","content":"duplicate"},{"role":"user","content":"question"}]',
                }
            )
        )
    )
    assert mapped["meta"]["input"]["messages"] == [
        {"role": "system", "content": "system"},
        {"role": "user", "content": "question"},
    ]


def test_tool_call_and_tool_result_formats():
    messages = [
        {
            "role": "assistant",
            "parts": [{"type": "tool_call", "name": "weather", "id": "call-1", "arguments": '{"city":"Boston"}'}],
        },
        {"role": "tool", "tool_call_id": "call-1", "content": "sunny"},
    ]
    mapped = only(batch(span(attributes={**CHAT, "gen_ai.input.messages": json.dumps(messages)})))
    assert mapped["meta"]["input"]["messages"] == [
        {
            "role": "assistant",
            "tool_calls": [{"name": "weather", "tool_id": "call-1", "arguments": {"city": "Boston"}}],
        },
        {"role": "tool", "tool_results": [{"tool_id": "call-1", "result": "sunny"}]},
    ]


def test_tool_span_scalar_io():
    mapped = only(
        batch(
            span(
                attributes={
                    "gen_ai.operation.name": "execute_tool",
                    "gen_ai.tool.name": "weather",
                    "gen_ai.tool.call.id": "call-1",
                    "gen_ai.tool.call.arguments": '{"city":"Boston"}',
                    "gen_ai.tool.call.result": "sunny",
                }
            )
        )
    )
    assert mapped["name"] == "weather"
    assert mapped["meta"]["span"]["kind"] == "tool"
    assert mapped["meta"]["input"] == {"value": '{"city":"Boston"}'}
    assert mapped["meta"]["output"] == {"value": "sunny"}


@pytest.mark.parametrize("operation", ["invoke_agent", "step", "unknown"])
def test_non_llm_single_turn_is_scalar_but_history_keeps_roles(operation):
    attributes = {"gen_ai.operation.name": operation, "gen_ai.input.messages": '[{"role":"user","content":"hello"}]'}
    assert only(batch(span(attributes=attributes)))["meta"]["input"] == {"value": "hello"}
    history = [{"role": "user", "content": "hello"}, {"role": "assistant", "content": "reply"}]
    attributes["gen_ai.input.messages"] = json.dumps(history)
    assert json.loads(only(batch(span(attributes=attributes)))["meta"]["input"]["value"]) == history


@pytest.mark.parametrize("name", ["gen_ai.usage.input_tokens", "gen_ai.cost.estimated_total"])
@pytest.mark.parametrize("invalid", [-1, "not a number", "NaN", "Infinity", True])
def test_invalid_usage_and_costs_warn_without_dropping_span(name, invalid):
    mapped = only(batch(span(attributes={**CHAT, name: invalid})))
    assert mapped["metrics"] == {}
    assert any("token_usage_" in warning or "cost_metrics_" in warning for warning in mapped["collection_errors"])


@pytest.mark.parametrize(
    "total",
    [
        {"gen_ai.usage.total_tokens": 0},
        {"langfuse.observation.usage_details": '{"total":0}'},
    ],
)
def test_explicit_zero_usage_and_cost_survive(total):
    mapped = only(
        batch(
            span(
                attributes={
                    **CHAT,
                    **total,
                    "gen_ai.usage.non_cached_input_tokens": 0,
                    "gen_ai.cost.estimated_input": 0,
                }
            )
        )
    )
    assert mapped["metrics"] == {"non_cached_input_tokens": 0, "total_tokens": 0, "estimated_input_cost": 0}


def test_usd_cost_precedence_currency_and_overflow():
    mapped = only(
        batch(
            span(
                attributes={
                    **CHAT,
                    "gen_ai.usage.cost.amount": 0.25,
                    "gen_ai.usage.cost.currency": "USD",
                    "llm.cost.total": 2.0,
                }
            )
        )
    )
    assert mapped["metrics"] == {"total_cost": 0.25}
    mapped = only(batch(span(attributes={**CHAT, "gen_ai.usage.cost.amount": 1, "gen_ai.usage.cost.currency": "EUR"})))
    assert mapped["metrics"] == {}
    assert "otel_warning_cost_currency_invalid" in mapped["collection_errors"]
    mapped = only(batch(span(attributes={**CHAT, "gen_ai.usage.cost": 2**63})))
    assert mapped["metrics"] == {}
    assert "otel_warning_cost_metrics_invalid" in mapped["collection_errors"]


def test_customer_metadata_cannot_override_model_identity():
    mapped = only(
        batch(
            span(
                attributes={
                    **CHAT,
                    "gen_ai.request.temperature": 0.5,
                    "_dd.ml_obs.metadata": '{"temperature":0,"model_name":"bad","nested":{"list":[1,true]}}',
                    "_dd.ml_obs.prompt_tracking": '{"template":"hello {name}","name":"greeting","rag_query_variables":["name"]}',
                }
            )
        )
    )
    assert mapped["meta"]["model_name"] == "model"
    assert mapped["meta"]["metadata"] == {"temperature": 0, "nested": {"list": [1, True]}}
    assert mapped["meta"]["input"]["prompt"] == {
        "template": "hello {name}",
        "name": "greeting",
        "id": "greeting",
        "_dd_query_variable_keys": ["name"],
    }


def test_content_and_custom_source_do_not_leak_into_tags():
    mapped = only(
        batch(
            span(
                attributes={
                    **CHAT,
                    "gen_ai.input.messages": '[{"role":"user","content":"secret"}]',
                    "input.value": "secret",
                    "source": "custom",
                    "tag.tags": ["source:custom", "team:test"],
                }
            )
        )
    )
    assert "source:otel" in mapped["tags"]
    assert "source:custom" not in mapped["tags"]
    assert not any("secret" in tag for tag in mapped["tags"])


def test_error_status_and_exception_details():
    mapped = only(
        batch(
            span(
                status={"code": "STATUS_CODE_ERROR", "message": "failed"},
                events=[
                    {
                        "name": "exception",
                        "attributes": attrs(
                            {
                                "exception.type": "ValueError",
                                "exception.message": "bad value",
                                "exception.stacktrace": "stack",
                            }
                        ),
                    }
                ],
            )
        )
    )
    assert mapped["status"] == "error"
    assert mapped["meta"]["error.message"] == "bad value"
    assert mapped["meta"]["error.type"] == "ValueError"


@pytest.mark.parametrize("modality,mime", [("image", "image/png"), ("audio", "audio/wav")])
def test_inline_media_uses_typed_fields(modality, mime):
    messages = [
        {"role": "user", "parts": [{"type": "uri", "uri": f"data:{mime};base64,Ynl0ZXM=", "modality": modality}]}
    ]
    mapped = only(batch(span(attributes={**CHAT, "gen_ai.input.messages": json.dumps(messages)})))
    message = mapped["meta"]["input"]["messages"][0]
    assert message["content"] == f"[{modality} blob: {mime}]"
    assert message[modality + "_parts"] == [{"mime_type": mime, "content": "Ynl0ZXM="}]
    assert "Ynl0ZXM=" not in message["content"]


def test_unsupported_blob_drops_bytes_with_warning():
    messages = [
        {
            "role": "user",
            "parts": [{"type": "blob", "modality": "video", "mime_type": "video/mp4", "content": "Ynl0ZXM="}],
        }
    ]
    mapped = only(batch(span(attributes={**CHAT, "gen_ai.input.messages": json.dumps(messages)})))
    assert "Ynl0ZXM=" not in json.dumps(mapped)
    assert "otel_warning_media_bytes_dropped" in mapped["collection_errors"]


def test_retrieval_documents_and_embedding_order():
    mapped = only(
        batch(
            span(
                attributes={
                    "openinference.span.kind": "RETRIEVER",
                    "input.value": "query",
                    "retrieval.documents.1.document.content": "second",
                    "retrieval.documents.0.document.content": "first",
                    "retrieval.documents.0.document.score": "0.9",
                    "retrieval.documents.0.document.metadata": '{"page":1}',
                }
            )
        )
    )
    assert mapped["meta"]["span"]["kind"] == "retrieval"
    assert mapped["meta"]["output"]["documents"] == [
        {"text": "first", "score": 0.9, "metadata": {"page": 1}},
        {"text": "second"},
    ]


def test_late_parent_changes_relationship_without_changing_ids():
    converter = OTLPConverter()
    child = converter.convert(batch(span(2, parent=1, attributes={**CHAT, "gen_ai.conversation.id": "session"}))).spans[
        0
    ]
    assert child["parent_id"] == "undefined"
    second = converter.convert(batch(span(1, attributes={"gen_ai.operation.name": "invoke_agent"})))
    assert len(second.spans) == len(second.updates) == 1
    assert second.updates[0]["trace_id"] == child["trace_id"]
    assert second.updates[0]["span_id"] == child["span_id"]
    assert second.updates[0]["parent_id"] == "1"
    assert second.spans[0]["session_id"] == "session"


def test_parent_search_skips_non_llm_spans():
    result = OTLPConverter().convert(
        batch(
            span(1, attributes={"gen_ai.operation.name": "invoke_agent"}),
            span(2, parent=1, attributes={"http.method": "POST"}),
            span(3, parent=2),
        )
    )
    assert {item["span_id"]: item["parent_id"] for item in result.spans} == {"1": "undefined", "3": "1"}


@pytest.mark.parametrize(
    "attribute,metric,amount",
    [
        ("gen_ai.usage.cost", "total_cost", 0.25),
        ("gen_ai.cost.estimated_total", "estimated_total_cost", 250_000_000),
        ("gen_ai.cost.estimated_input", "estimated_input_cost", 125_000_000),
        ("gen_ai.cost.estimated_output", "estimated_output_cost", 125_000_000),
        ("gen_ai.cost.estimated_cache_read_input", "estimated_cache_read_input_cost", 100),
        ("gen_ai.cost.estimated_cache_write_input", "estimated_cache_write_input_cost", 200),
        ("gen_ai.cost.estimated_non_cached_input", "estimated_non_cached_input_cost", 300),
        ("gen_ai.cost.estimated_reasoning_output", "estimated_reasoning_output_cost", 400),
    ],
)
def test_nested_llm_spans_preserve_declared_kind_and_cost(attribute, metric, amount):
    parent = span(
        1,
        attributes={
            **CHAT,
            "gen_ai.usage.prompt_tokens": 7,
            "gen_ai.usage.completion_tokens": 3,
            "gen_ai.usage.total_tokens": 10,
            attribute: amount,
        },
    )
    child = span(2, parent=1, attributes={**CHAT, "gen_ai.usage.input_tokens": 7, "gen_ai.usage.output_tokens": 3})
    mapped = {item["span_id"]: item for item in OTLPConverter().convert(batch(parent, child)).spans}
    assert mapped["1"]["meta"]["span"]["kind"] == "llm"
    assert mapped["2"]["meta"]["span"]["kind"] == "llm"
    assert mapped["1"]["metrics"][metric] == amount
    assert metric not in mapped["2"]["metrics"]


@pytest.mark.parametrize("explicit_kind", [False, True])
@pytest.mark.parametrize("child_tokens", [2, 3])
def test_nested_spans_preserve_each_llm_usage(explicit_kind, child_tokens):
    attributes = CHAT if explicit_kind else {"gen_ai.request.model": "model"}
    mapped = OTLPConverter().convert(
        batch(
            span(1, attributes={**attributes, "gen_ai.usage.output_tokens": 2}),
            span(2, parent=1, attributes={**attributes, "gen_ai.usage.output_tokens": child_tokens}),
        )
    )
    assert [item["meta"]["span"]["kind"] for item in mapped.spans] == ["llm", "llm"]
    assert [item["metrics"]["output_tokens"] for item in mapped.spans] == [2, child_tokens]


def test_standard_model_attributes_do_not_duplicate_an_explicit_llm_child():
    wrapper = span(
        1,
        attributes={
            "gen_ai.request.model": "model",
            "gen_ai.usage.output_tokens": 3,
        },
    )
    mapped = OTLPConverter().convert(batch(wrapper, span(2, parent=1)))
    assert [item["meta"]["span"]["kind"] for item in mapped.spans] == ["workflow", "llm"]


def test_generic_inference_rejects_server_and_partial_exports():
    attributes = {"gen_ai.request.model": "model", "gen_ai.usage.output_tokens": 3}
    assert only(batch(span(attributes=attributes)))["meta"]["span"]["kind"] == "llm"
    assert only(batch(span(attributes=attributes, kind="SPAN_KIND_SERVER")))["meta"]["span"]["kind"] == "workflow"
    mapped = OTLPConverter().convert(batch(span(attributes=attributes)), partial=True)
    assert mapped.spans[0]["meta"]["span"]["kind"] == "workflow"


def test_cyclic_revisions_preserve_accepted_spans():
    converter = OTLPConverter()
    previous = converter.convert(batch(span(1))).spans[0]
    result = converter.convert(batch(span(1, parent=2), span(2, parent=1)))
    assert result.spans == result.updates == []
    assert "otel_warning_cyclic_trace" in result.warnings
    assert converter.convert(batch(span(1))).spans == []
    recovered = converter.convert(batch(span(2, parent=1)))
    assert recovered.spans[0]["parent_id"] == "1"
    assert recovered.spans[0]["trace_id"] == previous["trace_id"]


def test_late_ownership_marker_does_not_retract_an_accepted_span():
    converter = OTLPConverter()
    converter.convert(batch(span(1)))
    result = converter.convert(batch(span(1, attributes={**CHAT, "_dd.llmobs.enabled": 1})))
    assert result.spans == result.updates == []
    assert "otel_warning_span_revision_ignored" in result.warnings
    assert converter.convert(batch(span(1))).spans == []


def test_full_width_trace_ids_and_links_do_not_collide():
    other_trace = "ffffffffffffffff" + TRACE[16:]
    link = {
        "trace_id": base64.b64encode(bytes.fromhex(TRACE)).decode(),
        "span_id": b64(2, 8),
        "attributes": attrs({"a.b": "first", "a_b": "second"}),
    }
    different = {**link, "trace_id": base64.b64encode(bytes.fromhex(other_trace)).decode()}
    mapped = OTLPConverter().convert(batch(span(1, links=[link, different]), span(2), span(2, trace=other_trace)))
    first = next(item for item in mapped.spans if item["span_id"] == "1" and item["apm_trace_id"] == TRACE)
    assert first["span_links"][0] == {"trace_id": first["trace_id"], "span_id": "2", "attributes": {"a_b": "first"}}
    target = next(item for item in mapped.spans if item["apm_trace_id"] == other_trace)
    assert first["span_links"][1]["trace_id"] == target["trace_id"]
    assert len({item["trace_id"] for item in mapped.spans}) == 2
    assert first["trace_id"] == uuid.uuid5(uuid.UUID("f47ac10b-58cc-4372-a567-0e02b2c3d479"), TRACE).hex


def test_sessions_do_not_share_parent_state():
    converter = OTLPConverter()
    converter.convert(batch(span(1)), session_token="one")
    mapped = converter.convert(batch(span(2, parent=1)), session_token="two")
    assert mapped.spans[0]["parent_id"] == "undefined"


def test_retained_state_is_bounded_and_expires():
    now = [0.0]
    converter = OTLPConverter(max_traces=1, ttl_seconds=10, clock=lambda: now[0])
    converter.convert(batch(span()))
    converter.convert(batch(span(trace="ffffffffffffffffffffffffffffffff")))
    assert converter.retained_trace_count == 1
    assert converter.evicted_traces == 1
    now[0] = 11
    converter.expire()
    assert converter.retained_trace_count == converter.estimated_bytes == 0
    assert converter.expired_traces == 1
    small = OTLPConverter(max_bytes=1)
    assert small.convert(batch(span())).spans
    assert small.retained_trace_count == small.estimated_bytes == 0


def test_invalid_ids_do_not_discard_other_spans():
    invalid = span(2)
    invalid["trace_id"] = "invalid"
    result = OTLPConverter().convert(batch(invalid, span(1)))
    assert len(result.spans) == 1
    assert "otel_warning_invalid_span" in result.warnings


@pytest.mark.parametrize("language,expected", [("javascript", "nodejs"), ("jvm", "java"), ("fr", "python")])
def test_language_tags_use_runtime_language(language, expected):
    converted = only(batch(span(attributes={**CHAT, "language": language})))
    assert [tag for tag in converted["tags"] if tag.startswith("language:")] == ["language:" + expected]


def test_invalid_custom_attribute_types_do_not_drop_valid_spans():
    converted = only(
        batch(span(attributes={"gen_ai.request.model": "model", "custom.attribute": [], "gen_ai.usage.output_tokens": 3}))
    )
    assert converted["meta"]["span"]["kind"] == "llm"


@pytest.mark.parametrize("extra_usage", [{}, {"gen_ai.usage.total_tokens": 10}])
def test_separate_spans_with_same_response_id_keep_their_usage(extra_usage):
    common = {
        "gen_ai.request.model": "model",
        "gen_ai.response.id": "response",
        "gen_ai.usage.input_tokens": 7,
        "gen_ai.usage.output_tokens": 3,
    }
    result = OTLPConverter().convert(
        batch(span(1, attributes=common), span(2, attributes={**common, **extra_usage}))
    )
    assert [item["meta"]["span"]["kind"] for item in result.spans] == ["llm", "llm"]
