"""Application retry handling must preserve sessions and distinct OTel calls."""

import copy

import pytest

from ddapm_test_agent.agent import make_otlp_http_app

from .test_lapdog_otel_intake import query
from .test_lapdog_otel_intake import send
from .test_lapdog_otel_mapping import CHAT
from .test_lapdog_otel_mapping import batch
from .test_lapdog_otel_mapping import span


@pytest.fixture
async def otlp(lapdog_agent, aiohttp_client):
    return await aiohttp_client(make_otlp_http_app(lapdog_agent.app["agent"]))


def native_span():
    return {"trace_id": "trace", "span_id": "span", "name": "call", "meta": {"span": {"kind": "llm"}}, "metrics": {}}


@pytest.mark.parametrize("missing", ["trace_id", "span_id"])
async def test_missing_identity_is_not_used_to_merge_spans(lapdog_agent, missing):
    source = native_span()
    del source[missing]
    for _ in range(2):
        response = await lapdog_agent.post("/evp_proxy/v2/api/v2/llmobs", json={"spans": [source]})
        assert response.status == 200
    spans = lapdog_agent.app["llmobs_event_platform_api"].get_llmobs_spans()
    assert len(spans) == 2


async def test_application_sessions_keep_separate_identity(lapdog_agent):
    for token in ("one", "two"):
        for _ in range(2):
            response = await lapdog_agent.post(
                "/evp_proxy/v2/api/v2/llmobs",
                json={"spans": [native_span()]},
                headers={"X-Datadog-Test-Session-Token": token},
            )
            assert response.status == 200
    api = lapdog_agent.app["llmobs_event_platform_api"]
    assert len(api.get_llmobs_spans("one")) == len(api.get_llmobs_spans("two")) == 1
    assert len(api.get_llmobs_spans()) == 2
    captures = [req for req in lapdog_agent.app["agent"]._requests if req.path == "/evp_proxy/v2/api/v2/llmobs"]
    assert len(captures) == 4


async def test_otel_retry_does_not_repeat_forwarding(otlp, lapdog_agent, monkeypatch):
    sent = []
    monkeypatch.setattr(
        lapdog_agent.app["lapdog_forwarding"], "forward_application_spans", lambda spans: sent.extend(spans)
    )
    source = span()
    for _ in range(2):
        await send(otlp, source)
    assert len(await query(lapdog_agent)) == len(sent) == 1
    captures = [req for req in lapdog_agent.app["agent"]._requests if req.path == "/v1/traces"]
    assert len(captures) == 2


async def test_same_otel_identity_from_two_scopes_is_one_span(otlp, lapdog_agent):
    payload = batch(span())
    scopes = payload["resource_spans"][0]["scope_spans"]
    scopes.append(copy.deepcopy(scopes[0]))
    scopes[1]["scope"]["name"] = "another-exporter"
    response = await otlp.post("/v1/traces", json=payload)
    assert response.status == 200
    assert len(await query(lapdog_agent)) == 1


@pytest.mark.parametrize("with_identity", [False, True])
async def test_different_otel_ids_remain_distinct_even_with_matching_content(otlp, lapdog_agent, with_identity):
    attributes = {
        **CHAT,
        "gen_ai.input.messages": '[{"content":"same prompt"}]',
        "gen_ai.usage.input_tokens": 7,
        "gen_ai.usage.output_tokens": 3,
    }
    if with_identity:
        attributes["gen_ai.response.id"] = "same-provider-response"
    first = batch(span(1, attributes=attributes))
    second = batch(span(2, attributes=attributes), scope="another-instrumentor")
    first["resource_spans"].extend(second["resource_spans"])
    response = await otlp.post("/v1/traces", json=first)
    assert response.status == 200
    assert len(await query(lapdog_agent)) == 2
