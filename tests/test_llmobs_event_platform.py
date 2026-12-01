import gzip
import json
import time

import msgpack
import pytest

from ddapm_test_agent.agent import make_otlp_http_app
from lapdog import model_pricing
from lapdog.llmobs_event_platform import _build_trace_aggregates
from lapdog.llmobs_event_platform import _dedupe_copilot_parent_metrics
from lapdog.llmobs_event_platform import _resolve_span_kind
from lapdog.llmobs_event_platform import extract_copilot_spans_from_otlp_traces
from lapdog.llmobs_event_platform import parse_time_window


@pytest.fixture
def agent(lapdog_agent):
    return lapdog_agent


@pytest.fixture
async def lapdog_otlp_client(lapdog_agent_app, aiohttp_client):
    """OTLP HTTP client sharing the Agent instance behind the Lapdog app."""
    return await aiohttp_client(make_otlp_http_app(lapdog_agent_app.app["agent"]))


@pytest.fixture
def llmobs_payload():
    return {
        "ml_app": "test-app",
        "tags": ["env:test", "service:test-service"],
        "spans": [
            {
                "name": "agent-workflow",
                "span_id": "span-root",
                "trace_id": "trace-123",
                "parent_id": "undefined",
                "status": "ok",
                "duration": 5_000_000_000,
                "start_ns": int(time.time() * 1_000_000_000),
                "meta": {
                    "span": {"kind": "agent"},
                    "input": {"value": "What is the weather?"},
                    "output": {"value": "The weather is sunny."},
                },
                "metrics": {"input_tokens": 10, "output_tokens": 20, "total_tokens": 30},
                "tags": [],
            },
            {
                "name": "llm-call",
                "span_id": "span-child",
                "trace_id": "trace-123",
                "parent_id": "span-root",
                "status": "ok",
                "duration": 2_000_000_000,
                "start_ns": int(time.time() * 1_000_000_000),
                "meta": {
                    "span": {"kind": "llm"},
                    "input": {"value": "Generate response"},
                    "output": {"value": "The weather is sunny."},
                    "model_name": "gpt-4",
                    "model_provider": "openai",
                },
                "metrics": {"input_tokens": 5, "output_tokens": 10, "total_tokens": 15},
                "tags": [],
            },
        ],
    }


async def _submit_llmobs_payload(agent, payload, path="/evp_proxy/v2/api/v2/llmobs"):
    data = gzip.compress(msgpack.packb(payload))
    return await agent.post(
        path,
        headers={"Content-Type": "application/msgpack", "Content-Encoding": "gzip"},
        data=data,
    )


# Tests from master branch (testing empty/stub responses)

_TEST_ORIGIN = "https://app.datadoghq.com"
_TEST_ORIGIN_HEADERS = {"Origin": _TEST_ORIGIN}


async def test_llmobs_logs_analytics_list_cors_headers(agent):
    resp = await agent.post(
        "/api/v1/logs-analytics/list",
        json={"query": "*"},
        headers=_TEST_ORIGIN_HEADERS,
    )
    assert resp.status == 200
    assert resp.headers.get("Access-Control-Allow-Origin") == _TEST_ORIGIN


async def test_llmobs_logs_analytics_list_cors_rejects_unknown_origin(agent):
    resp = await agent.post(
        "/api/v1/logs-analytics/list",
        json={"query": "*"},
        headers={"Origin": "https://evil.example.com"},
    )
    assert resp.status == 200
    assert "Access-Control-Allow-Origin" not in resp.headers


async def test_llmobs_logs_analytics_list_options(agent):
    resp = await agent.options("/api/v1/logs-analytics/list", headers=_TEST_ORIGIN_HEADERS)
    assert resp.status == 200
    assert resp.headers.get("Access-Control-Allow-Origin") == _TEST_ORIGIN
    assert "POST" in resp.headers.get("Access-Control-Allow-Methods", "")
    allowed_headers = resp.headers.get("Access-Control-Allow-Headers", "")
    assert "x-csrf-token" in allowed_headers.lower()


async def test_llmobs_aggregate_options(agent):
    resp = await agent.options("/api/v1/logs-analytics/aggregate", headers=_TEST_ORIGIN_HEADERS)
    assert resp.status == 200
    assert resp.headers.get("Access-Control-Allow-Origin") == _TEST_ORIGIN


async def test_llmobs_facets_list(agent):
    resp = await agent.get("/api/ui/event-platform/llmobs/facets")
    assert resp.status == 200
    data = await resp.json()
    assert "facets" in data


async def test_llmobs_facets_list_options(agent):
    resp = await agent.options("/api/ui/event-platform/llmobs/facets", headers=_TEST_ORIGIN_HEADERS)
    assert resp.status == 200
    assert resp.headers.get("Access-Control-Allow-Origin") == _TEST_ORIGIN


async def test_llmobs_trace_options(agent):
    resp = await agent.options("/api/ui/llm-obs/v1/trace/test-trace-id", headers=_TEST_ORIGIN_HEADERS)
    assert resp.status == 200
    assert resp.headers.get("Access-Control-Allow-Origin") == _TEST_ORIGIN


async def test_llmobs_query_rewriter_facet_info(agent):
    resp = await agent.post(
        "/api/unstable/llm-obs-query-rewriter/facet_info",
        json={"facet": "ml_app"},
    )
    assert resp.status == 200
    data = await resp.json()
    assert data["status"] == "done"


async def test_llmobs_query_rewriter_facet_range_info(agent):
    resp = await agent.post(
        "/api/unstable/llm-obs-query-rewriter/facet_range_info",
        json={"facet_range_info": {"path": "@duration"}},
    )
    assert resp.status == 200
    data = await resp.json()
    assert data["status"] == "done"
    assert data["result"]["min"] == 0
    assert data["result"]["max"] == 0


async def test_query_scalar(agent):
    resp = await agent.post(
        "/api/ui/query/scalar",
        json={"data": []},
    )
    assert resp.status == 200
    data = await resp.json()
    assert "data" in data
    assert len(data["data"]) == 1
    assert data["data"][0]["type"] == "scalar_response"
    assert data["data"][0]["attributes"]["columns"] == []


async def test_query_scalar_options(agent):
    resp = await agent.options("/api/ui/query/scalar", headers=_TEST_ORIGIN_HEADERS)
    assert resp.status == 200
    assert resp.headers.get("Access-Control-Allow-Origin") == _TEST_ORIGIN


def _scalar_request(queries, from_ms=None, to_ms=None, formulas=None):
    attrs = {"queries": queries}
    if from_ms is not None:
        attrs["from"] = from_ms
    if to_ms is not None:
        attrs["to"] = to_ms
    if formulas is not None:
        attrs["formulas"] = formulas
    return {"data": [{"type": "scalar_request", "attributes": attrs}]}


async def test_query_scalar_count_no_groupby(agent, llmobs_payload):
    await _submit_llmobs_payload(agent, llmobs_payload)
    resp = await agent.post(
        "/api/ui/query/scalar",
        json=_scalar_request(
            [
                {
                    "name": "query1",
                    "data_source": "llm_observability",
                    "indexes": ["llmobs"],
                    "search": {"query": ""},
                    "compute": {"aggregation": "count"},
                }
            ]
        ),
    )
    assert resp.status == 200
    data = await resp.json()
    assert len(data["data"]) == 1
    cols = data["data"][0]["attributes"]["columns"]
    assert len(cols) == 1
    assert cols[0]["type"] == "number"
    assert cols[0]["values"] == [2.0]


async def test_query_scalar_group_by_kind(agent, llmobs_payload):
    await _submit_llmobs_payload(agent, llmobs_payload)
    resp = await agent.post(
        "/api/ui/query/scalar",
        json=_scalar_request(
            [
                {
                    "name": "query1",
                    "data_source": "llm_observability",
                    "indexes": ["llmobs"],
                    "search": {"query": ""},
                    "compute": {"aggregation": "count"},
                    "group_by": [{"facet": "@meta.span.kind", "limit": 10, "sort": {"order": "desc"}}],
                }
            ]
        ),
    )
    assert resp.status == 200
    data = await resp.json()
    cols = data["data"][0]["attributes"]["columns"]
    assert len(cols) == 2
    group_col, num_col = cols
    assert group_col["type"] == "group"
    assert group_col["name"] == "@meta.span.kind"
    # Two kinds present in fixture: agent and llm, one span each.
    assert sorted([v[0] for v in group_col["values"]]) == ["agent", "llm"]
    assert num_col["type"] == "number"
    assert num_col["values"] == [1.0, 1.0]


async def test_query_scalar_avg_duration(agent, llmobs_payload):
    await _submit_llmobs_payload(agent, llmobs_payload)
    resp = await agent.post(
        "/api/ui/query/scalar",
        json=_scalar_request(
            [
                {
                    "name": "query1",
                    "data_source": "llm_observability",
                    "indexes": ["llmobs"],
                    "compute": {"aggregation": "avg", "metric": "@duration"},
                }
            ]
        ),
    )
    assert resp.status == 200
    data = await resp.json()
    cols = data["data"][0]["attributes"]["columns"]
    assert len(cols) == 1
    # Fixture durations: 5e9 + 2e9 averaged = 3.5e9.
    assert cols[0]["values"] == [3_500_000_000.0]


async def test_query_scalar_ignores_time_window(agent, llmobs_payload):
    # The sibling list/aggregate endpoints return spans regardless of the
    # UI's time window, so the scalar endpoint must do the same — otherwise
    # the LLMObs Sessions table renders rows with blank cost / token columns
    # for any session older than the UI's (short) timeframe.
    await _submit_llmobs_payload(agent, llmobs_payload)
    resp = await agent.post(
        "/api/ui/query/scalar",
        json=_scalar_request(
            [
                {
                    "name": "query1",
                    "data_source": "llm_observability",
                    "indexes": ["llmobs"],
                    "compute": {"aggregation": "count"},
                }
            ],
            from_ms=1,
            to_ms=1000,
        ),
    )
    data = await resp.json()
    assert data["data"][0]["attributes"]["columns"][0]["values"] == [2.0]


async def test_query_scalar_search_query_filters(agent, llmobs_payload):
    await _submit_llmobs_payload(agent, llmobs_payload)
    resp = await agent.post(
        "/api/ui/query/scalar",
        json=_scalar_request(
            [
                {
                    "name": "query1",
                    "data_source": "llm_observability",
                    "indexes": ["llmobs"],
                    "search": {"query": "@meta.span.kind:llm"},
                    "compute": {"aggregation": "count"},
                }
            ]
        ),
    )
    data = await resp.json()
    assert data["data"][0]["attributes"]["columns"][0]["values"] == [1.0]


async def test_query_scalar_unknown_data_source(agent, llmobs_payload):
    await _submit_llmobs_payload(agent, llmobs_payload)
    resp = await agent.post(
        "/api/ui/query/scalar",
        json=_scalar_request(
            [
                {
                    "name": "query1",
                    "data_source": "metrics",
                    "query": "sum:foo{*}",
                    "aggregator": "sum",
                }
            ]
        ),
    )
    assert resp.status == 200
    data = await resp.json()
    cols = data["data"][0]["attributes"]["columns"]
    assert len(cols) == 1
    assert cols[0]["type"] == "number"
    assert cols[0]["values"] == [0.0]


async def test_query_scalar_multi_request(agent, llmobs_payload):
    await _submit_llmobs_payload(agent, llmobs_payload)
    body = {
        "data": [
            {
                "type": "scalar_request",
                "attributes": {
                    "queries": [
                        {
                            "name": "query1",
                            "data_source": "llm_observability",
                            "indexes": ["llmobs"],
                            "compute": {"aggregation": "count"},
                        }
                    ]
                },
            },
            {
                "type": "scalar_request",
                "attributes": {
                    "queries": [
                        {
                            "name": "query1",
                            "data_source": "llm_observability",
                            "indexes": ["llmobs"],
                            "compute": {"aggregation": "sum", "metric": "@metrics.total_tokens"},
                        }
                    ]
                },
            },
        ]
    }
    resp = await agent.post("/api/ui/query/scalar", json=body)
    data = await resp.json()
    assert len(data["data"]) == 2
    assert data["data"][0]["attributes"]["columns"][0]["values"] == [2.0]
    # Fixture total_tokens: 30 + 15 = 45.
    assert data["data"][1]["attributes"]["columns"][0]["values"] == [45.0]


async def test_query_scalar_trace_rollup_metric(agent, llmobs_payload):
    # Fixture has 2 spans on the same trace; only the LLM token count contributes to @trace totals.
    # @trace.total_tokens rolls up per-trace from LLM spans = 15, and
    # because both spans share trace-123, sum(@trace.total_tokens) over all
    # spans must dedupe to 15 (not 30).
    await _submit_llmobs_payload(agent, llmobs_payload)
    resp = await agent.post(
        "/api/ui/query/scalar",
        json=_scalar_request(
            [
                {
                    "name": "query1",
                    "data_source": "llm_observability",
                    "indexes": ["llmobs"],
                    "compute": {"aggregation": "sum", "metric": "@trace.total_tokens"},
                }
            ]
        ),
    )
    data = await resp.json()
    cols = data["data"][0]["attributes"]["columns"]
    assert cols[0]["values"] == [15.0]


async def test_query_scalar_formulas_reference_query(agent, llmobs_payload):
    await _submit_llmobs_payload(agent, llmobs_payload)
    resp = await agent.post(
        "/api/ui/query/scalar",
        json=_scalar_request(
            [
                {
                    "name": "q1",
                    "data_source": "llm_observability",
                    "indexes": ["llmobs"],
                    "compute": {"aggregation": "count"},
                }
            ],
            formulas=[{"formula": "q1", "alias": "span_count"}],
        ),
    )
    data = await resp.json()
    cols = data["data"][0]["attributes"]["columns"]
    assert len(cols) == 1
    assert cols[0]["name"] == "span_count"
    assert cols[0]["values"] == [2.0]


# Functional tests (testing actual span data flow)


async def test_llmobs_submit_spans(agent, llmobs_payload):
    resp = await _submit_llmobs_payload(agent, llmobs_payload)
    assert resp.status == 200


async def test_llmobs_list_empty(agent):
    resp = await agent.post(
        "/api/unstable/llm-obs-query-rewriter/list?type=llmobs",
        json={"list": {"search": {"query": ""}, "limit": 50}},
    )
    assert resp.status == 200
    data = await resp.json()
    assert data["status"] == "done"
    assert data["hitCount"] == 0


async def test_llmobs_list_returns_spans(agent, llmobs_payload):
    await _submit_llmobs_payload(agent, llmobs_payload)
    resp = await agent.post(
        "/api/unstable/llm-obs-query-rewriter/list?type=llmobs",
        json={"list": {"search": {"query": ""}, "limit": 50}},
    )
    assert resp.status == 200
    data = await resp.json()
    assert data["status"] == "done"
    assert data["hitCount"] == 2


async def test_llmobs_list_returns_spans_v4(agent, llmobs_payload):
    await _submit_llmobs_payload(agent, llmobs_payload, path="/evp_proxy/v4/api/v2/llmobs")
    resp = await agent.post(
        "/api/unstable/llm-obs-query-rewriter/list?type=llmobs",
        json={"list": {"search": {"query": ""}, "limit": 50}},
    )
    assert resp.status == 200
    data = await resp.json()
    assert data["status"] == "done"
    assert data["hitCount"] == 2


@pytest.mark.parametrize("span_count", [4, 5])
async def test_llmobs_list_paging_for_session_spans(agent, llmobs_payload, span_count):
    llmobs_payload["spans"] = [
        {
            "name": f"span-{i}",
            "span_id": f"span-{i}",
            "trace_id": "trace-1",
            "start_ns": 1_700_000_000_000_000_000 + (i // 2),
            "tags": ["session_id:session-1"],
        }
        for i in range(span_count)
    ]
    llmobs_payload["spans"].append(
        {
            "name": "other-session",
            "span_id": "other-session",
            "trace_id": "trace-2",
            "start_ns": 1_700_000_000_000_000_010,
            "tags": ["session_id:session-2"],
        }
    )
    await _submit_llmobs_payload(agent, llmobs_payload)

    paging = None
    seen = []
    while True:
        resp = await agent.post(
            "/api/unstable/llm-obs-query-rewriter/list?type=llmobs",
            json={
                "list": {
                    "search": {"query": "@event_type:span AND @session_id:session-1"},
                    "limit": 2,
                    "paging": paging,
                }
            },
        )
        assert resp.status == 200
        data = await resp.json()
        assert data["hitCount"] == span_count
        result = data["result"]
        assert result["count"] == len(result["events"])
        seen.extend(event["id"] for event in result["events"])
        paging = result.get("paging")
        if not paging:
            break

    assert len(seen) == span_count
    assert len(set(seen)) == span_count
    assert set(seen) == {f"span-{i}" for i in range(span_count)}


async def test_llmobs_list_parent_children_cross_page(agent, llmobs_payload):
    llmobs_payload["spans"] = [
        {"span_id": "parent", "trace_id": "trace-1", "start_ns": 20},
        {"span_id": "child", "trace_id": "trace-1", "parent_id": "parent", "start_ns": 10},
        {"span_id": "other-child", "trace_id": "trace-2", "parent_id": "parent", "start_ns": 5},
    ]
    await _submit_llmobs_payload(agent, llmobs_payload)

    resp = await agent.post("/api/unstable/llm-obs-query-rewriter/list?type=llmobs", json={"list": {"limit": 1}})
    data = await resp.json()
    assert data["hitCount"] == 3
    parent = data["result"]["events"][0]["event"]["custom"]
    assert parent["span_id"] == "parent"
    assert parent["children_ids"] == ["child"]


async def test_llmobs_list_paging_identical_span_keys(agent, llmobs_payload):
    llmobs_payload["spans"] = [
        {"name": f"copy-{i}", "span_id": "same", "trace_id": "trace-1", "start_ns": 10} for i in range(3)
    ]
    await _submit_llmobs_payload(agent, llmobs_payload)

    paging = None
    names = []
    while True:
        resp = await agent.post(
            "/api/unstable/llm-obs-query-rewriter/list?type=llmobs", json={"list": {"limit": 1, "paging": paging}}
        )
        result = (await resp.json())["result"]
        names.extend(event["event"]["custom"]["name"] for event in result["events"])
        paging = result.get("paging")
        if not paging:
            break

    assert set(names) == {"copy-0", "copy-1", "copy-2"}
    assert len(names) == 3


async def test_llmobs_list_paging_ascending_and_from(agent, llmobs_payload):
    llmobs_payload["spans"] = [
        {"span_id": f"span-{i}", "trace_id": "trace-1", "start_ns": 1_700_000_000_000_000_000 + i} for i in range(3)
    ]
    await _submit_llmobs_payload(agent, llmobs_payload)

    body = {"list": {"limit": 2, "sorts": [{"time": {"order": "asc"}}]}}
    first = (await (await agent.post("/api/unstable/llm-obs-query-rewriter/list?type=llmobs", json=body)).json())[
        "result"
    ]
    assert [event["id"] for event in first["events"]] == ["span-0", "span-1"]

    body["list"]["paging"] = first["paging"]
    second = (await (await agent.post("/api/unstable/llm-obs-query-rewriter/list?type=llmobs", json=body)).json())[
        "result"
    ]
    assert [event["id"] for event in second["events"]] == ["span-2"]
    assert "paging" not in second

    body["list"]["paging"] = {"from": first["paging"]["after"]}
    inclusive = (await (await agent.post("/api/unstable/llm-obs-query-rewriter/list?type=llmobs", json=body)).json())[
        "result"
    ]
    assert [event["id"] for event in inclusive["events"]] == ["span-1", "span-2"]


@pytest.mark.parametrize("paging", [{"after": "not-a-cursor"}, "not-an-object"])
async def test_llmobs_list_rejects_bad_paging_cursor(agent, paging):
    resp = await agent.post(
        "/api/unstable/llm-obs-query-rewriter/list?type=llmobs",
        json={"list": {"limit": 2, "paging": paging}},
    )
    assert resp.status == 400


@pytest.mark.parametrize("path", ["/evp_proxy/v2/api/v2/llmobs", "/evp_proxy/v4/api/v2/llmobs"])
async def test_lapdog_estimates_generic_llm_spans_and_updates(agent, llmobs_payload, monkeypatch, tmp_path, path):
    prices = [
        {
            "id": "openai",
            "model_match": {"starts_with": "gpt-"},
            "models": [{"id": "gpt-4", "match": {"equals": "gpt-4"}, "prices": {"input_mtok": 2, "output_mtok": 8}}],
        }
    ]
    price_file = tmp_path / "prices.json"
    price_file.write_bytes(json.dumps(prices).encode())
    monkeypatch.setattr(model_pricing, "PRICE_PATH", price_file)
    monkeypatch.setattr(model_pricing, "_catalog", None)
    monkeypatch.setattr(model_pricing, "_catalog_stamp", None)

    await _submit_llmobs_payload(agent, llmobs_payload, path=path)
    api = agent.app["llmobs_event_platform_api"]
    spans = api.get_llmobs_spans()
    llm = next(span for span in spans if span["span_id"] == "span-child")
    root = next(span for span in spans if span["span_id"] == "span-root")
    assert llm["metrics"]["estimated_total_cost"] == 5 * 2000 + 10 * 8000
    assert "estimated_total_cost" not in root["metrics"]

    update = {"spans": [{"span_id": "span-child", "metrics": {"output_tokens": 20}}]}
    assert api.update_spans(json.dumps(update).encode(), "application/json") == 1
    assert llm["metrics"]["estimated_total_cost"] == 5 * 2000 + 20 * 8000

    external = {"spans": [{"span_id": "span-child", "metrics": {"estimated_total_cost": 123}}]}
    assert api.update_spans(json.dumps(external).encode(), "application/json") == 1
    assert llm["metrics"]["estimated_total_cost"] == 123


async def test_partial_span_update_keeps_unset_fields(agent, llmobs_payload):
    llmobs_payload["spans"][0]["session_id"] = "sess-1"
    llmobs_payload["spans"][0]["tags"] = ["user:alice"]
    await _submit_llmobs_payload(agent, llmobs_payload)
    api = agent.app["llmobs_event_platform_api"]
    root = next(span for span in api.get_llmobs_spans() if span["span_id"] == "span-root")

    update = {"spans": [{"span_id": "span-root", "metrics": {"output_tokens": 99}}]}
    assert api.update_spans(json.dumps(update).encode(), "application/json") == 1

    assert root["metrics"]["output_tokens"] == 99
    assert root["ml_app"] == "test-app"
    assert root["service"] == "test-service"
    assert root["env"] == "test"
    assert root["session_id"] == "sess-1"
    assert "user:alice" in root["tags"]
    assert root["meta"]["span"]["kind"] == "agent"


async def test_lapdog_estimates_synthetic_v04_llm_span(agent, monkeypatch, tmp_path):
    prices = [
        {
            "id": "openai",
            "model_match": {"starts_with": "gpt-"},
            "models": [{"id": "gpt-4", "match": {"equals": "gpt-4"}, "prices": {"input_mtok": 2, "output_mtok": 8}}],
        }
    ]
    price_file = tmp_path / "prices.json"
    price_file.write_bytes(json.dumps(prices).encode())
    monkeypatch.setattr(model_pricing, "PRICE_PATH", price_file)
    monkeypatch.setattr(model_pricing, "_catalog", None)
    monkeypatch.setattr(model_pricing, "_catalog_stamp", None)
    payload = _v04_trace_with_llmobs_for_list_tests(
        llmobs_overrides={"meta": {"span": {"kind": "llm"}, "model_name": "gpt-4", "model_provider": "openai"}}
    )
    resp = await agent.put("/v0.4/traces", headers=_V04_TRACE_HEADERS, data=payload)
    assert resp.status == 200
    spans = agent.app["llmobs_event_platform_api"].get_llmobs_spans()
    assert spans[0]["metrics"]["estimated_total_cost"] == 5 * 2000 + 7 * 8000


async def test_generic_span_is_priced_after_cache_becomes_available(agent, llmobs_payload, monkeypatch, tmp_path):
    price_file = tmp_path / "prices.json"
    monkeypatch.setattr(model_pricing, "PRICE_PATH", price_file)
    monkeypatch.setattr(model_pricing, "_catalog", None)
    monkeypatch.setattr(model_pricing, "_catalog_stamp", None)
    await _submit_llmobs_payload(agent, llmobs_payload)
    api = agent.app["llmobs_event_platform_api"]
    llm = next(span for span in api.get_llmobs_spans() if span["span_id"] == "span-child")
    assert "estimated_total_cost" not in llm["metrics"]
    prices = [
        {
            "id": "openai",
            "models": [{"id": "gpt-4", "match": {"equals": "gpt-4"}, "prices": {"input_mtok": 2, "output_mtok": 8}}],
        }
    ]
    price_file.write_bytes(json.dumps(prices).encode())
    api.get_llmobs_spans()
    assert llm["metrics"]["estimated_total_cost"] == 5 * 2000 + 10 * 8000


_V04_TRACE_HEADERS = {
    "Content-Type": "application/msgpack",
    "X-Datadog-Trace-Count": "1",
    "Datadog-Meta-Tracer-Version": "v0.1",
    "datadog-meta-lang": "python",
}


def _v04_trace_with_llmobs_for_list_tests(span_id=1234, trace_id=4321, llmobs_overrides=None):
    llmobs = {
        "trace_id": "11111111111111111111111111111111",
        "parent_id": "undefined",
        "name": "openai.chat.completion",
        "meta": {"span": {"kind": "llm"}, "input": {"value": "hi"}, "output": {"value": "hello"}},
        "metrics": {"input_tokens": 5, "output_tokens": 7, "total_tokens": 12},
        "tags": {"env": "test", "ml_app": "my-app"},
    }
    if llmobs_overrides:
        llmobs.update(llmobs_overrides)
    return msgpack.packb(
        [
            [
                {
                    "name": "openai.request",
                    "span_id": span_id,
                    "trace_id": trace_id,
                    "start": 1_700_000_000_000_000_000,
                    "duration": 250_000_000,
                    "meta": {},
                    "meta_struct": {"_llmobs": msgpack.packb(llmobs)},
                }
            ]
        ]
    )


async def _list_llmobs(agent):
    resp = await agent.post(
        "/api/unstable/llm-obs-query-rewriter/list?type=llmobs",
        json={"list": {"search": {"query": ""}, "limit": 50}},
    )
    assert resp.status == 200
    return await resp.json()


async def test_llmobs_list_returns_spans_from_v04_meta_struct(agent):
    resp = await agent.put("/v0.4/traces", headers=_V04_TRACE_HEADERS, data=_v04_trace_with_llmobs_for_list_tests())
    assert resp.status == 200, await resp.text()

    data = await _list_llmobs(agent)
    assert data["hitCount"] == 1
    event = data["result"]["events"][0]["event"]["custom"]
    assert event["span_id"] == "1234"
    assert event["trace_id"] == "11111111111111111111111111111111"
    assert event["meta"]["span"]["kind"] == "llm"


async def test_llmobs_list_merges_evp_and_meta_struct_spans(agent, llmobs_payload):
    await _submit_llmobs_payload(agent, llmobs_payload)  # 2 EVP spans
    resp = await agent.put(
        "/v0.4/traces",
        headers=_V04_TRACE_HEADERS,
        data=_v04_trace_with_llmobs_for_list_tests(span_id=9999, trace_id=8888),
    )
    assert resp.status == 200, await resp.text()
    assert (await _list_llmobs(agent))["hitCount"] == 3


async def test_llmobs_list_dedupes_evp_post_against_meta_struct(agent):
    same_trace_id = "22222222222222222222222222222222"
    evp_envelope = {
        "spans": [
            {
                "name": "openai.chat.completion",
                "span_id": "1234",
                "trace_id": same_trace_id,
                "parent_id": "undefined",
                "status": "ok",
                "duration": 1,
                "start_ns": 1,
                "meta": {"span": {"kind": "llm"}},
                "metrics": {},
                "tags": [],
            }
        ],
    }
    resp = await agent.post(
        "/evp_proxy/v2/api/v2/llmobs",
        headers={"Content-Type": "application/msgpack", "Content-Encoding": "gzip"},
        data=gzip.compress(msgpack.packb(evp_envelope)),
    )
    assert resp.status == 200, await resp.text()

    resp = await agent.put(
        "/v0.4/traces",
        headers=_V04_TRACE_HEADERS,
        data=_v04_trace_with_llmobs_for_list_tests(llmobs_overrides={"trace_id": same_trace_id}),
    )
    assert resp.status == 200, await resp.text()

    assert (await _list_llmobs(agent))["hitCount"] == 1


async def test_llmobs_list_filter_by_span_kind(agent, llmobs_payload):
    await _submit_llmobs_payload(agent, llmobs_payload)
    resp = await agent.post(
        "/api/unstable/llm-obs-query-rewriter/list?type=llmobs",
        json={"list": {"search": {"query": "@meta.span.kind:llm"}, "limit": 50}},
    )
    assert resp.status == 200
    data = await resp.json()
    assert data["hitCount"] == 1
    assert data["result"]["events"][0]["event"]["custom"]["meta"]["span"]["kind"] == "llm"


async def test_llmobs_list_filter_root_spans(agent, llmobs_payload):
    await _submit_llmobs_payload(agent, llmobs_payload)
    resp = await agent.post(
        "/api/unstable/llm-obs-query-rewriter/list?type=llmobs",
        json={"list": {"search": {"query": "@parent_id:undefined"}, "limit": 50}},
    )
    assert resp.status == 200
    data = await resp.json()
    assert data["hitCount"] == 1
    assert data["result"]["events"][0]["event"]["custom"]["parent_id"] == "undefined"


async def test_llmobs_list_filter_by_duration(agent, llmobs_payload):
    await _submit_llmobs_payload(agent, llmobs_payload)
    resp = await agent.post(
        "/api/unstable/llm-obs-query-rewriter/list?type=llmobs",
        json={"list": {"search": {"query": "@duration:>=3s"}, "limit": 50}},
    )
    assert resp.status == 200
    data = await resp.json()
    assert data["hitCount"] == 1
    assert data["result"]["events"][0]["event"]["custom"]["duration"] == 5_000_000_000


async def test_llmobs_fetch_one(agent, llmobs_payload):
    await _submit_llmobs_payload(agent, llmobs_payload)
    resp = await agent.post(
        "/api/unstable/llm-obs-query-rewriter/fetch_one?type=llmobs",
        json={"eventId": "span-root"},
    )
    assert resp.status == 200
    data = await resp.json()
    assert data["status"] == "done"


async def test_llmobs_trace(agent, llmobs_payload):
    await _submit_llmobs_payload(agent, llmobs_payload)
    resp = await agent.get("/api/ui/llm-obs/v1/trace/trace-123")
    assert resp.status == 200
    data = await resp.json()
    assert "data" in data
    assert data["data"]["attributes"]["root_id"] is not None


@pytest.mark.parametrize(
    "span,expected",
    [
        ({"meta": {"span": {"kind": "tool"}}}, "tool"),
        ({"meta": {"span": {"kind": "agent"}}}, "agent"),
        ({"meta": {"span.kind": "tool"}}, "tool"),
        ({"meta": {"span.kind": "workflow"}}, "workflow"),
        # nested form takes precedence over flat when both are present
        ({"meta": {"span": {"kind": "tool"}, "span.kind": "agent"}}, "tool"),
        # falls back to "llm" for missing / empty / malformed
        ({"meta": {}}, "llm"),
        ({"meta": {"span": {}}}, "llm"),
        ({"meta": {"span": {"kind": ""}}}, "llm"),
        ({"meta": {"span.kind": ""}}, "llm"),
        ({}, "llm"),
        ({"meta": "not-a-dict"}, "llm"),
    ],
)
def test_resolve_span_kind(span, expected):
    assert _resolve_span_kind(span) == expected


async def test_llmobs_trace_preserves_nested_span_kind(agent):
    """The trace endpoint must report the LLMObs span kind (tool/agent/etc.) from `meta.span.kind`.

    Regression for #368: tool/agent spans were rendering as kind="llm".
    """
    now = int(time.time() * 1_000_000_000)
    payload = {
        "ml_app": "kinds",
        "tags": [],
        "spans": [
            {
                "name": "my_agent",
                "span_id": "s-agent",
                "trace_id": "trace-kinds-nested",
                "parent_id": "undefined",
                "status": "ok",
                "start_ns": now,
                "duration": 1_000_000,
                "meta": {"span": {"kind": "agent"}},
                "metrics": {},
                "tags": [],
            },
            {
                "name": "my_tool",
                "span_id": "s-tool",
                "trace_id": "trace-kinds-nested",
                "parent_id": "s-agent",
                "status": "ok",
                "start_ns": now + 1,
                "duration": 1_000_000,
                "meta": {"span": {"kind": "tool"}},
                "metrics": {},
                "tags": [],
            },
        ],
    }
    await _submit_llmobs_payload(agent, payload)
    resp = await agent.get("/api/ui/llm-obs/v1/trace/trace-kinds-nested")
    spans = (await resp.json())["data"]["attributes"]["spans"]
    by_name = {s["name"]: s for s in spans.values()}
    assert by_name["my_agent"]["kind"] == "agent"
    assert by_name["my_agent"]["meta"]["span"]["kind"] == "agent"
    assert by_name["my_tool"]["kind"] == "tool"
    assert by_name["my_tool"]["meta"]["span"]["kind"] == "tool"


async def test_llmobs_trace_preserves_flat_span_kind(agent):
    """Senders that emit `meta["span.kind"]` (flat dotted key) instead of the nested
    `meta["span"]["kind"]` form must also have their kind preserved.

    Regression for #368: lapdog was defaulting these to kind="llm".
    """
    now = int(time.time() * 1_000_000_000)
    payload = {
        "ml_app": "kinds",
        "tags": [],
        "spans": [
            {
                "name": "my_tool",
                "span_id": "s-tool-flat",
                "trace_id": "trace-kinds-flat",
                "parent_id": "undefined",
                "status": "ok",
                "start_ns": now,
                "duration": 1_000_000,
                "meta": {"span.kind": "tool"},
                "metrics": {},
                "tags": [],
            },
        ],
    }
    await _submit_llmobs_payload(agent, payload)
    resp = await agent.get("/api/ui/llm-obs/v1/trace/trace-kinds-flat")
    spans = (await resp.json())["data"]["attributes"]["spans"]
    span = next(iter(spans.values()))
    assert span["kind"] == "tool"
    assert span["meta"]["span"]["kind"] == "tool"


async def test_llmobs_aggregate(agent, llmobs_payload):
    await _submit_llmobs_payload(agent, llmobs_payload)
    resp = await agent.post(
        "/api/unstable/llm-obs-query-rewriter/aggregate?type=llmobs",
        json={},
    )
    assert resp.status == 200
    data = await resp.json()
    assert data["status"] == "done"


async def test_llmobs_aggregate_trace_rollup_metric_counts_each_trace_once(agent, llmobs_payload):
    await _submit_llmobs_payload(agent, llmobs_payload)
    resp = await agent.post(
        "/api/unstable/llm-obs-query-rewriter/aggregate?type=llmobs",
        json={
            "aggregate": {
                "compute": [
                    {
                        "total": {
                            "metric": "@trace.total_tokens",
                            "output": "@trace.total_tokens:sum",
                            "aggregation": "sum",
                        }
                    }
                ],
                "indexes": ["llmobs"],
            }
        },
    )
    assert resp.status == 200
    data = await resp.json()
    values = data["result"]["values"]
    assert values[0]["metrics"]["@trace.total_tokens:sum"] == 15


async def test_llmobs_aggregate_group_by_session_id(agent):
    now = int(time.time() * 1_000_000_000)
    session_a_early = {
        "ml_app": "test-app",
        "tags": [],
        "spans": [
            {
                "name": "root-a-early",
                "span_id": "span-a1",
                "trace_id": "trace-a1",
                "parent_id": "undefined",
                "session_id": "session-a",
                "status": "ok",
                "start_ns": now - 2000,
                "duration": 1_000_000,
                "meta": {"span": {"kind": "agent"}},
                "metrics": {},
                "tags": [],
            }
        ],
    }
    session_a_late = {
        "ml_app": "test-app",
        "tags": [],
        "spans": [
            {
                "name": "root-a-late",
                "span_id": "span-a2",
                "trace_id": "trace-a2",
                "parent_id": "undefined",
                "session_id": "session-a",
                "status": "ok",
                "start_ns": now - 1000,
                "duration": 1_000_000,
                "meta": {"span": {"kind": "agent"}},
                "metrics": {},
                "tags": [],
            }
        ],
    }
    session_b = {
        "ml_app": "test-app",
        "tags": [],
        "spans": [
            {
                "name": "root-b",
                "span_id": "span-b1",
                "trace_id": "trace-b1",
                "parent_id": "undefined",
                "session_id": "session-b",
                "status": "ok",
                "start_ns": now,
                "duration": 1_000_000,
                "meta": {"span": {"kind": "agent"}},
                "metrics": {},
                "tags": [],
            }
        ],
    }
    for payload in [session_a_early, session_a_late, session_b]:
        await _submit_llmobs_payload(agent, payload)

    aggregate_query = {
        "aggregate": {
            "groupBy": [
                {
                    "field": {
                        "id": "@session_id",
                        "output": "@session_id",
                        "limit": 50,
                        "sort": {"metric": {"order": "desc", "id": "timestamp:min"}},
                    }
                }
            ],
            "compute": [
                {"total": {"metric": "@trace_id", "output": "@trace_id:earliest", "aggregation": "earliest"}},
                {"total": {"metric": "@trace_id", "output": "@trace_id:latest", "aggregation": "latest"}},
                {"total": {"metric": "count", "output": "count:count", "aggregation": "count"}},
                {
                    "list": {
                        "columns": ["@session_id"],
                        "output": "@session_id:latest",
                        "sort": {"time": {"order": "desc"}},
                    }
                },
            ],
            "search": {"query": "@parent_id:undefined @session_id:*"},
            "indexes": ["llmobs"],
        }
    }
    resp = await agent.post(
        "/api/unstable/llm-obs-query-rewriter/aggregate?type=llmobs",
        json=aggregate_query,
    )
    assert resp.status == 200
    data = await resp.json()
    assert data["status"] == "done"
    assert data["type"] == "aggregate"

    values = data["result"]["values"]
    assert len(values) == 2

    # Groups are sorted desc by latest start_ns; session-b has the most recent span
    session_b_entry = values[0]
    session_a_entry = values[1]

    assert session_b_entry["by"]["@session_id"] == "session-b"
    assert session_b_entry["metrics"]["count:count"] == 1
    assert session_b_entry["metrics"]["@trace_id:earliest"] == "trace-b1"
    assert session_b_entry["metrics"]["@trace_id:latest"] == "trace-b1"
    assert session_b_entry["metrics"]["@session_id:latest"] == [["session-b"]]

    assert session_a_entry["by"]["@session_id"] == "session-a"
    assert session_a_entry["metrics"]["count:count"] == 2
    # earliest = span with the smallest start_ns
    assert session_a_entry["metrics"]["@trace_id:earliest"] == "trace-a1"
    # latest = span with the largest start_ns
    assert session_a_entry["metrics"]["@trace_id:latest"] == "trace-a2"

    assert "paging" not in data["result"]


async def test_llmobs_aggregate_paging_for_session_groups(agent, llmobs_payload):
    llmobs_payload["spans"] = [
        {
            "span_id": f"span-{i}",
            "trace_id": f"trace-{i}",
            "session_id": f"session-{i}",
            "start_ns": 1_700_000_000_000_000_000 + i,
        }
        for i in range(5)
    ]
    await _submit_llmobs_payload(agent, llmobs_payload)

    body = {
        "aggregate": {
            "groupBy": [{"field": {"id": "@session_id", "output": "@session_id", "limit": 2}}],
            "compute": [{"total": {"metric": "count", "output": "count", "aggregation": "count"}}],
        }
    }
    seen = []
    while True:
        resp = await agent.post("/api/unstable/llm-obs-query-rewriter/aggregate?type=llmobs", json=body)
        assert resp.status == 200
        result = (await resp.json())["result"]
        seen.extend(value["by"]["@session_id"] for value in result["values"])
        if "paging" not in result:
            break
        body["aggregate"]["paging"] = result["paging"]

    assert seen == [f"session-{i}" for i in reversed(range(5))]


@pytest.mark.parametrize("paging", ["bad", {"after": "bad"}, {"after": {"@session_id": "bad"}}])
async def test_llmobs_aggregate_rejects_bad_paging_cursor(agent, paging):
    resp = await agent.post(
        "/api/unstable/llm-obs-query-rewriter/aggregate?type=llmobs",
        json={
            "aggregate": {
                "groupBy": [{"field": {"id": "@session_id", "output": "@session_id", "limit": 2}}],
                "paging": paging,
            }
        },
    )
    assert resp.status == 400


async def test_llmobs_aggregate_includes_copilot_otlp_session(agent, lapdog_otlp_client):
    now = int(time.time() * 1_000_000_000)
    payload = {
        "resourceSpans": [
            {
                "resource": {
                    "attributes": [
                        {"key": "service.name", "value": {"stringValue": "github-copilot-cli"}},
                        {"key": "service.version", "value": {"stringValue": "1.0.51"}},
                        {"key": "agent.framework", "value": {"stringValue": "github-copilot"}},
                        {"key": "agent.runtime", "value": {"stringValue": "cli"}},
                    ]
                },
                "scopeSpans": [
                    {
                        "scope": {"name": "github.copilot", "version": "1.0.51"},
                        "spans": [
                            {
                                "traceId": "7aa56cab037f78e3c8b38b628fd67288",
                                "spanId": "027c6f9675520315",
                                "name": "invoke_agent",
                                "kind": 3,
                                "startTimeUnixNano": str(now),
                                "endTimeUnixNano": str(now + 3_700_000_000),
                                "attributes": [
                                    {"key": "gen_ai.operation.name", "value": {"stringValue": "invoke_agent"}},
                                    {"key": "gen_ai.provider.name", "value": {"stringValue": "github"}},
                                    {
                                        "key": "gen_ai.request.model",
                                        "value": {"stringValue": "claude-opus-4.7-1m-internal"},
                                    },
                                    {
                                        "key": "gen_ai.conversation.id",
                                        "value": {"stringValue": "conversation-123"},
                                    },
                                    {"key": "gen_ai.usage.input_tokens", "value": {"intValue": "41531"}},
                                    {"key": "gen_ai.usage.output_tokens", "value": {"intValue": "27"}},
                                    {
                                        "key": "gen_ai.usage.cache_creation.input_tokens",
                                        "value": {"intValue": "41525"},
                                    },
                                    {"key": "github.copilot.cost", "value": {"intValue": "1"}},
                                    {
                                        "key": "github.copilot.interaction_id",
                                        "value": {"stringValue": "interaction-123"},
                                    },
                                ],
                            },
                            {
                                "traceId": "7aa56cab037f78e3c8b38b628fd67288",
                                "spanId": "d9e1aded59245440",
                                "parentSpanId": "027c6f9675520315",
                                "name": "chat claude-opus-4.7-1m-internal",
                                "kind": 3,
                                "startTimeUnixNano": str(now),
                                "endTimeUnixNano": str(now + 3_500_000_000),
                                "attributes": [
                                    {"key": "gen_ai.operation.name", "value": {"stringValue": "chat"}},
                                    {"key": "gen_ai.provider.name", "value": {"stringValue": "github"}},
                                    {
                                        "key": "gen_ai.request.model",
                                        "value": {"stringValue": "claude-opus-4.7-1m-internal"},
                                    },
                                    {
                                        "key": "gen_ai.conversation.id",
                                        "value": {"stringValue": "conversation-123"},
                                    },
                                    {"key": "gen_ai.usage.input_tokens", "value": {"intValue": "41531"}},
                                    {"key": "gen_ai.usage.output_tokens", "value": {"intValue": "27"}},
                                    {
                                        "key": "gen_ai.usage.cache_creation.input_tokens",
                                        "value": {"intValue": "41525"},
                                    },
                                    {"key": "github.copilot.cost", "value": {"intValue": "1"}},
                                    {
                                        "key": "github.copilot.interaction_id",
                                        "value": {"stringValue": "interaction-123"},
                                    },
                                ],
                            },
                        ],
                    }
                ],
            }
        ]
    }
    resp = await lapdog_otlp_client.post("/v1/traces", json=payload)
    assert resp.status == 200

    aggregate_query = {
        "aggregate": {
            "groupBy": [
                {
                    "field": {
                        "id": "@session_id",
                        "output": "@session_id",
                        "limit": 50,
                        "sort": {"metric": {"order": "desc", "id": "timestamp:min"}},
                    }
                }
            ],
            "compute": [
                {"total": {"metric": "count", "output": "count:count", "aggregation": "count"}},
                {"total": {"metric": "@trace.input_tokens", "output": "@trace.input_tokens:sum", "aggregation": "sum"}},
                {
                    "total": {
                        "metric": "@trace.output_tokens",
                        "output": "@trace.output_tokens:sum",
                        "aggregation": "sum",
                    }
                },
                {"total": {"metric": "@trace.total_tokens", "output": "@trace.total_tokens:sum", "aggregation": "sum"}},
                {
                    "total": {
                        "metric": "@trace.estimated_total_cost",
                        "output": "@trace.estimated_total_cost:sum",
                        "aggregation": "sum",
                    }
                },
            ],
            "search": {"query": "@parent_id:undefined @session_id:*"},
            "indexes": ["llmobs"],
        }
    }
    resp = await agent.post(
        "/api/unstable/llm-obs-query-rewriter/aggregate?type=llmobs",
        json=aggregate_query,
    )
    assert resp.status == 200
    data = await resp.json()
    values = data["result"]["values"]
    assert len(values) == 1
    assert values[0]["by"]["@session_id"] == "conversation-123"
    assert values[0]["metrics"]["count:count"] == 1
    assert values[0]["metrics"]["@trace.input_tokens:sum"] == 41531
    assert values[0]["metrics"]["@trace.output_tokens:sum"] == 27
    assert values[0]["metrics"]["@trace.total_tokens:sum"] == 41558
    assert values[0]["metrics"]["@trace.estimated_total_cost:sum"] == 1


def test_copilot_otlp_session_with_multiple_trace_ids_rolls_up_each_trace():
    payload = {
        "resourceSpans": [
            {
                "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "github-copilot-cli"}}]},
                "scopeSpans": [
                    {
                        "spans": [
                            {
                                "traceId": "trace-a",
                                "spanId": "span-a",
                                "name": "chat",
                                "startTimeUnixNano": "100",
                                "endTimeUnixNano": "200",
                                "attributes": [
                                    {"key": "gen_ai.conversation.id", "value": {"stringValue": "conversation-123"}},
                                    {"key": "gen_ai.usage.input_tokens", "value": {"intValue": "10"}},
                                ],
                            },
                            {
                                "traceId": "trace-b",
                                "spanId": "span-b",
                                "name": "chat",
                                "startTimeUnixNano": "300",
                                "endTimeUnixNano": "400",
                                "attributes": [
                                    {"key": "gen_ai.conversation.id", "value": {"stringValue": "conversation-123"}},
                                    {"key": "gen_ai.usage.input_tokens", "value": {"intValue": "20"}},
                                ],
                            },
                        ]
                    }
                ],
            }
        ]
    }

    spans = extract_copilot_spans_from_otlp_traces(payload)
    roots = [span for span in spans if span["parent_id"] == "undefined"]
    trace_aggregates = _build_trace_aggregates(spans)

    assert len(roots) == 2
    assert {root["trace_id"] for root in roots} == {"trace-a", "trace-b"}
    assert {span["parent_id"] for span in spans if span["span_id"] == "span-a"} == {"copilot-session-trace-a"}
    assert {span["parent_id"] for span in spans if span["span_id"] == "span-b"} == {"copilot-session-trace-b"}
    assert sum(trace_aggregates[root["trace_id"]]["input_tokens"] for root in roots) == 30


def _single_copilot_span_payload(
    attributes,
    status=None,
    trace_id="trace-current",
    span_id="span-current",
    parent_span_id=None,
):
    span = {
        "traceId": trace_id,
        "spanId": span_id,
        "name": "chat current-model",
        "startTimeUnixNano": "100",
        "endTimeUnixNano": "200",
        "attributes": attributes,
    }
    if parent_span_id is not None:
        span["parentSpanId"] = parent_span_id
    if status is not None:
        span["status"] = status
    return {
        "resourceSpans": [
            {
                "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "github-copilot-cli"}}]},
                "scopeSpans": [{"spans": [span]}],
            }
        ]
    }


def test_copilot_otlp_uses_current_cache_write_attribute():
    payload = _single_copilot_span_payload(
        [
            {"key": "gen_ai.usage.input_tokens", "value": {"intValue": "25"}},
            {"key": "gen_ai.usage.cache_write.input_tokens", "value": {"intValue": "20"}},
        ]
    )

    spans = extract_copilot_spans_from_otlp_traces(payload)
    child = next(span for span in spans if span["span_id"] == "span-current")

    assert child["metrics"]["cache_write_input_tokens"] == 20


def test_copilot_otlp_prefers_explicit_current_cache_write_zero():
    payload = _single_copilot_span_payload(
        [
            {"key": "gen_ai.usage.cache_write.input_tokens", "value": {"intValue": "0"}},
            {"key": "gen_ai.usage.cache_creation.input_tokens", "value": {"intValue": "9"}},
        ]
    )

    spans = extract_copilot_spans_from_otlp_traces(payload)
    child = next(span for span in spans if span["span_id"] == "span-current")

    assert child["metrics"]["cache_write_input_tokens"] == 0


def test_copilot_otlp_malformed_metrics_do_not_drop_the_trace():
    payload = _single_copilot_span_payload(
        [
            {"key": "gen_ai.usage.input_tokens", "value": {"stringValue": "not-an-int"}},
            {"key": "github.copilot.cost", "value": {"stringValue": "not-a-float"}},
        ]
    )

    spans = extract_copilot_spans_from_otlp_traces(payload)
    child = next(span for span in spans if span["span_id"] == "span-current")

    assert child["metrics"]["input_tokens"] == 0
    assert child["metrics"]["estimated_total_cost"] == 0


def test_copilot_otlp_maps_error_status():
    payload = _single_copilot_span_payload([], status={"code": 2, "message": "provider failed"})

    spans = extract_copilot_spans_from_otlp_traces(payload)
    child = next(span for span in spans if span["span_id"] == "span-current")

    assert child["status"] == "error"
    assert child["meta"]["error"]["message"] == "provider failed"


def test_copilot_otlp_marks_root_error_when_child_errors():
    payload = _single_copilot_span_payload([], status={"code": 2, "message": "provider failed"})

    spans = extract_copilot_spans_from_otlp_traces(payload)
    root = next(span for span in spans if span["parent_id"] == "undefined")

    assert root["status"] == "error"


def test_copilot_otlp_deduplicates_each_metric_independently():
    payload = _single_copilot_span_payload(
        [{"key": "gen_ai.usage.input_tokens", "value": {"intValue": "10"}}],
        span_id="parent",
    )
    payload["resourceSpans"][0]["scopeSpans"][0]["spans"].append(
        _single_copilot_span_payload(
            [
                {"key": "gen_ai.usage.input_tokens", "value": {"intValue": "10"}},
                {"key": "github.copilot.cost", "value": {"doubleValue": 1.0}},
            ],
            span_id="child",
            parent_span_id="parent",
        )["resourceSpans"][0]["scopeSpans"][0]["spans"][0]
    )

    spans = extract_copilot_spans_from_otlp_traces(payload)
    parent = next(span for span in spans if span["span_id"] == "parent")
    child = next(span for span in spans if span["span_id"] == "child")

    assert parent["metrics"]["input_tokens"] == 0
    assert child["metrics"]["input_tokens"] == 10
    assert child["metrics"]["estimated_total_cost"] == 1.0


def test_copilot_otlp_nested_metric_deduplication_is_order_independent():
    def span(span_id, parent_id, tokens=10):
        return {
            "span_id": span_id,
            "parent_id": parent_id,
            "metrics": {
                "input_tokens": tokens,
                "output_tokens": 0,
                "total_tokens": tokens,
                "cache_read_input_tokens": 0,
                "cache_write_input_tokens": 0,
                "estimated_total_cost": 0,
            },
        }

    trees = (
        [span("grand", "root"), span("parent", "grand"), span("child", "parent")],
        [span("child", "parent"), span("parent", "grand"), span("grand", "root")],
        [span("grand", "root"), span("parent", "grand", 0), span("child", "parent")],
        [span("child", "parent"), span("parent", "grand", 0), span("grand", "root")],
    )
    for spans in trees:
        _dedupe_copilot_parent_metrics(spans)
        assert sum(item["metrics"]["input_tokens"] for item in spans) == 10


def test_copilot_otlp_uses_one_session_for_all_spans_in_a_trace():
    payload = _single_copilot_span_payload(
        [{"key": "gen_ai.conversation.id", "value": {"stringValue": "conversation-current"}}],
        span_id="parent",
    )
    payload["resourceSpans"][0]["scopeSpans"][0]["spans"].append(
        _single_copilot_span_payload([], span_id="child", parent_span_id="parent")["resourceSpans"][0]["scopeSpans"][0][
            "spans"
        ][0]
    )

    spans = extract_copilot_spans_from_otlp_traces(payload)
    roots = [span for span in spans if span["parent_id"] == "undefined"]
    child = next(span for span in spans if span["span_id"] == "child")

    assert len(roots) == 1
    assert {span["session_id"] for span in spans} == {"conversation-current"}
    assert child["parent_id"] == "parent"


def test_copilot_otlp_deduplicates_retried_span_ids():
    payload = _single_copilot_span_payload([{"key": "gen_ai.usage.input_tokens", "value": {"intValue": "10"}}])
    duplicate = dict(payload["resourceSpans"][0]["scopeSpans"][0]["spans"][0])
    payload["resourceSpans"][0]["scopeSpans"][0]["spans"].append(duplicate)

    spans = extract_copilot_spans_from_otlp_traces(payload)

    assert [span["span_id"] for span in spans].count("span-current") == 1


async def test_copilot_otlp_spans_split_across_requests_share_one_tree(agent, lapdog_otlp_client):
    conversation = [{"key": "gen_ai.conversation.id", "value": {"stringValue": "conversation-current"}}]
    parent_payload = _single_copilot_span_payload(conversation, span_id="parent")
    child_payload = _single_copilot_span_payload(conversation, span_id="child", parent_span_id="parent")

    parent_response = await lapdog_otlp_client.post("/v1/traces", json=parent_payload)
    child_response = await lapdog_otlp_client.post("/v1/traces", json=child_payload)
    assert parent_response.status == 200
    assert child_response.status == 200

    response = await agent.post(
        "/api/unstable/llm-obs-query-rewriter/list?type=llmobs",
        json={"list": {"search": {"query": ""}, "limit": 50}},
    )
    assert response.status == 200
    events = [item["event"]["custom"] for item in (await response.json())["result"]["events"]]
    roots = [event for event in events if event["parent_id"] == "undefined"]
    child = next(event for event in events if event["span_id"] == "child")

    assert len(roots) == 1, [(event.get("span_id"), event.get("name"), event.get("parent_id")) for event in events]
    assert child["parent_id"] == "parent"


def _copilot_child(attributes, span_id, parent_span_id=None):
    return _single_copilot_span_payload(attributes, span_id=span_id, parent_span_id=parent_span_id)["resourceSpans"][0][
        "scopeSpans"
    ][0]["spans"][0]


def _copilot_tree_payload(parent_attributes, children):
    payload = _single_copilot_span_payload(parent_attributes, span_id="parent")
    spans = payload["resourceSpans"][0]["scopeSpans"][0]["spans"]
    for index, attributes in enumerate(children):
        spans.append(_copilot_child(attributes, span_id=f"child-{index}", parent_span_id="parent"))
    return payload


def _operation(name):
    return {"key": "gen_ai.operation.name", "value": {"stringValue": name}}


def test_copilot_otlp_infinite_values_are_treated_as_malformed():
    payload = _single_copilot_span_payload(
        [
            {"key": "gen_ai.usage.input_tokens", "value": {"doubleValue": "Infinity"}},
            {"key": "gen_ai.usage.output_tokens", "value": {"doubleValue": "-Infinity"}},
            {"key": "github.copilot.cost", "value": {"doubleValue": "Infinity"}},
        ]
    )

    spans = extract_copilot_spans_from_otlp_traces(payload)
    child = next(span for span in spans if span["span_id"] == "span-current")

    assert child["metrics"]["input_tokens"] == 0
    assert child["metrics"]["output_tokens"] == 0
    assert child["metrics"]["estimated_total_cost"] == 0


def test_copilot_otlp_span_kind_follows_operation_name():
    payload = _copilot_tree_payload(
        [_operation("invoke_agent")],
        [[_operation("chat")], [_operation("execute_tool")], []],
    )

    spans = {span["span_id"]: span for span in extract_copilot_spans_from_otlp_traces(payload)}

    assert spans["parent"]["meta"]["span"]["kind"] == "agent"
    assert spans["child-0"]["meta"]["span"]["kind"] == "llm"
    assert spans["child-1"]["meta"]["span"]["kind"] == "tool"
    assert spans["child-2"]["meta"]["span"]["kind"] == "llm"


def test_copilot_otlp_deduplicates_fractional_parent_cost():
    def cost(value):
        return {"key": "github.copilot.cost", "value": {"doubleValue": value}}

    payload = _copilot_tree_payload([cost(0.3)], [[cost(0.1)], [cost(0.2)]])

    spans = extract_copilot_spans_from_otlp_traces(payload)
    parent = next(span for span in spans if span["span_id"] == "parent")
    trace_cost = _build_trace_aggregates(spans)["trace-current"]["estimated_total_cost"]

    assert parent["metrics"]["estimated_total_cost"] == 0
    assert trace_cost == pytest.approx(0.3)


def test_copilot_otlp_total_tokens_follow_deduplicated_input_and_output():
    def usage(input_tokens, output_tokens):
        return [
            {"key": "gen_ai.usage.input_tokens", "value": {"intValue": str(input_tokens)}},
            {"key": "gen_ai.usage.output_tokens", "value": {"intValue": str(output_tokens)}},
        ]

    payload = _copilot_tree_payload(usage(10, 5), [usage(10, 0)])

    spans = extract_copilot_spans_from_otlp_traces(payload)
    parent = next(span for span in spans if span["span_id"] == "parent")
    rollup = _build_trace_aggregates(spans)["trace-current"]

    assert parent["metrics"]["input_tokens"] == 0
    assert parent["metrics"]["total_tokens"] == 5
    assert rollup["input_tokens"] == 10
    assert rollup["output_tokens"] == 5
    assert rollup["total_tokens"] == 15


def test_copilot_otlp_trace_rollup_keeps_agent_only_usage():
    payload = _copilot_tree_payload(
        [_operation("invoke_agent"), {"key": "gen_ai.usage.output_tokens", "value": {"intValue": "7"}}],
        [[_operation("chat"), {"key": "gen_ai.usage.input_tokens", "value": {"intValue": "3"}}]],
    )

    spans = extract_copilot_spans_from_otlp_traces(payload)
    rollup = _build_trace_aggregates(spans)["trace-current"]

    assert rollup["input_tokens"] == 3
    assert rollup["output_tokens"] == 7
    assert rollup["total_tokens"] == 10


async def test_copilot_span_updates_survive_later_reads(agent, lapdog_otlp_client):
    payload = _single_copilot_span_payload([{"key": "gen_ai.usage.input_tokens", "value": {"intValue": "10"}}])
    assert (await lapdog_otlp_client.post("/v1/traces", json=payload)).status == 200
    api = agent.app["llmobs_event_platform_api"]
    assert any(span["span_id"] == "span-current" for span in api.get_llmobs_spans())

    update = {"spans": [{"span_id": "span-current", "metrics": {"output_tokens": 4}, "tags": ["reviewed:yes"]}]}
    assert api.update_spans(json.dumps(update).encode(), "application/json") == 1

    for _ in range(2):
        span = next(span for span in api.get_llmobs_spans() if span["span_id"] == "span-current")
        assert span["metrics"]["output_tokens"] == 4
        assert span["metrics"]["input_tokens"] == 10
        assert "reviewed:yes" in span["tags"]


async def test_llmobs_cors_headers(agent):
    resp = await agent.post(
        "/api/unstable/llm-obs-query-rewriter/list?type=llmobs",
        json={},
        headers=_TEST_ORIGIN_HEADERS,
    )
    assert resp.headers.get("Access-Control-Allow-Origin") == _TEST_ORIGIN


async def test_llmobs_options(agent):
    resp = await agent.options("/api/unstable/llm-obs-query-rewriter/list", headers=_TEST_ORIGIN_HEADERS)
    assert resp.status == 200
    assert resp.headers.get("Access-Control-Allow-Origin") == _TEST_ORIGIN
    assert "POST" in resp.headers.get("Access-Control-Allow-Methods", "")


# Facet filter query tests


def _create_span_for_facet_test(
    span_id: int,
    trace_id: int,
    ml_app: str = "test-app",
    span_kind: str = "llm",
    duration: int = 1000000000,
) -> dict:  # type: ignore[type-arg]
    """Create a span for facet testing."""
    return {
        "span_id": str(span_id),
        "trace_id": str(trace_id),
        "parent_id": "0",
        "name": "test-span",
        "status": "ok",
        "start_ns": int(time.time() * 1_000_000_000),
        "duration": duration,
        "tags": [f"ml_app:{ml_app}", "service:test", "env:test"],
        "meta": {
            "span": {"kind": span_kind},
            "input": {"value": "test"},
            "output": {"value": "test"},
        },
        "metrics": {"input_tokens": 10, "output_tokens": 5, "total_tokens": 15},
    }


async def _submit_spans_for_facet_test(agent, spans):
    """Submit spans for facet testing."""
    payload = {"_dd.stage": "raw", "event_type": "span", "spans": spans}
    data = gzip.compress(msgpack.packb(payload))
    resp = await agent.post(
        "/evp_proxy/v2/api/v2/llmobs",
        headers={"Content-Type": "application/msgpack", "Content-Encoding": "gzip"},
        data=data,
    )
    assert resp.status == 200
    return resp


async def test_facet_info_with_filter_query(agent):
    """Test facet_info respects filter query when computing values."""
    spans = [
        _create_span_for_facet_test(1, 100, ml_app="app-1", span_kind="llm"),
        _create_span_for_facet_test(2, 100, ml_app="app-1", span_kind="chain"),
        _create_span_for_facet_test(3, 101, ml_app="app-2", span_kind="llm"),
    ]
    await _submit_spans_for_facet_test(agent, spans)

    # Request facet info for ml_app, filtered by span_kind=llm
    resp = await agent.post(
        "/api/unstable/llm-obs-query-rewriter/facet_info",
        json={
            "facet_info": {
                "path": "@ml_app",
                "limit": 10,
                "search": {"query": "@meta.span.kind:llm"},
            }
        },
    )
    assert resp.status == 200

    data = await resp.json()
    fields = data["result"]["fields"]

    # Should only count spans with kind=llm
    field_map = {f["field"]: f["value"] for f in fields}
    assert field_map.get("app-1") == 1  # Only 1 llm span in app-1
    assert field_map.get("app-2") == 1  # 1 llm span in app-2


async def test_span_cost_metrics_surfaced_in_list(agent):
    """Span-level estimated cost metrics are passed through to the list response."""
    span = _create_span_for_facet_test(1, 200)
    span["metrics"].update(
        {
            "estimated_input_cost": 3_000_000,
            "estimated_output_cost": 15_000_000,
            "estimated_total_cost": 18_000_000,
        }
    )
    await _submit_spans_for_facet_test(agent, [span])

    resp = await agent.post(
        "/api/unstable/llm-obs-query-rewriter/list?type=llmobs",
        json={"list": {"search": {"query": ""}, "limit": 50}},
    )
    assert resp.status == 200
    data = await resp.json()
    assert data["hitCount"] == 1

    metrics = data["result"]["events"][0]["event"]["custom"]["metrics"]
    assert metrics["estimated_input_cost"] == 3_000_000
    assert metrics["estimated_output_cost"] == 15_000_000
    assert metrics["estimated_total_cost"] == 18_000_000


async def test_trace_estimated_total_cost_aggregated_across_spans(agent):
    """@trace.estimated_total_cost is the sum of estimated_total_cost across LLM spans in the trace."""
    span_a = _create_span_for_facet_test(1, 300)
    span_a["metrics"]["estimated_total_cost"] = 10_000_000
    span_b = _create_span_for_facet_test(2, 300)
    span_b["metrics"]["estimated_total_cost"] = 5_000_000
    agent_rollup = _create_span_for_facet_test(3, 300, span_kind="agent")
    agent_rollup["metrics"]["estimated_total_cost"] = 15_000_000
    await _submit_spans_for_facet_test(agent, [span_a, span_b, agent_rollup])

    resp = await agent.post(
        "/api/unstable/llm-obs-query-rewriter/list?type=llmobs",
        json={"list": {"search": {"query": ""}, "limit": 50}},
    )
    assert resp.status == 200
    data = await resp.json()

    # All spans share trace 300, but the agent rollup should not be counted again.
    for event in data["result"]["events"]:
        assert event["event"]["custom"]["trace"]["estimated_total_cost"] == 15_000_000


async def test_trace_token_metrics_aggregated_across_spans(agent):
    """@trace.input_tokens, output_tokens, and total_tokens are summed across LLM spans in the trace."""
    span_a = _create_span_for_facet_test(1, 400)
    span_a["metrics"] = {"input_tokens": 10, "output_tokens": 20, "total_tokens": 30}
    span_b = _create_span_for_facet_test(2, 400)
    span_b["metrics"] = {"input_tokens": 5, "output_tokens": 10, "total_tokens": 15}
    agent_rollup = _create_span_for_facet_test(3, 400, span_kind="agent")
    agent_rollup["metrics"] = {"input_tokens": 15, "output_tokens": 30, "total_tokens": 45}
    await _submit_spans_for_facet_test(agent, [span_a, span_b, agent_rollup])

    resp = await agent.post(
        "/api/unstable/llm-obs-query-rewriter/list?type=llmobs",
        json={"list": {"search": {"query": ""}, "limit": 50}},
    )
    assert resp.status == 200
    data = await resp.json()

    for event in data["result"]["events"]:
        trace = event["event"]["custom"]["trace"]
        assert trace["input_tokens"] == 15
        assert trace["output_tokens"] == 30
        assert trace["total_tokens"] == 45


async def test_trace_level_fields_populated_for_session_query(agent):
    """Trace-level token and cost fields ignore root agent metric rollups for session-id-filtered queries."""
    now = int(time.time() * 1_000_000_000)
    root_span = {
        "span_id": "span-sess-root",
        "trace_id": "trace-sess-1",
        "parent_id": "undefined",
        "name": "root",
        "status": "ok",
        "start_ns": now,
        "duration": 1_000_000_000,
        "session_id": "session-xyz",
        "tags": ["session_id:session-xyz"],
        "meta": {"span": {"kind": "agent"}},
        "metrics": {
            "input_tokens": 8,
            "output_tokens": 12,
            "total_tokens": 20,
            "estimated_total_cost": 7_000_000,
        },
    }
    child_span = {
        "span_id": "span-sess-child",
        "trace_id": "trace-sess-1",
        "parent_id": "span-sess-root",
        "name": "llm-call",
        "status": "ok",
        "start_ns": now,
        "duration": 500_000_000,
        "session_id": "session-xyz",
        "tags": ["session_id:session-xyz"],
        "meta": {"span": {"kind": "llm"}},
        "metrics": {
            "input_tokens": 4,
            "output_tokens": 6,
            "total_tokens": 10,
            "estimated_total_cost": 3_000_000,
        },
    }
    await _submit_spans_for_facet_test(agent, [root_span, child_span])

    resp = await agent.post(
        "/api/unstable/llm-obs-query-rewriter/list?type=llmobs",
        json={"list": {"search": {"query": "@parent_id:undefined @session_id:session-xyz"}, "limit": 50}},
    )
    assert resp.status == 200
    data = await resp.json()
    assert data["hitCount"] == 1

    trace = data["result"]["events"][0]["event"]["custom"]["trace"]
    assert trace["input_tokens"] == 4
    assert trace["output_tokens"] == 6
    assert trace["total_tokens"] == 10
    assert trace["estimated_total_cost"] == 3_000_000


async def test_facet_range_info_with_filter_query(agent):
    """Test facet_range_info respects filter query."""
    spans = [
        _create_span_for_facet_test(1, 100, ml_app="app-1", duration=1000000000),
        _create_span_for_facet_test(2, 100, ml_app="app-1", duration=2000000000),
        _create_span_for_facet_test(3, 101, ml_app="app-2", duration=10000000000),
    ]
    await _submit_spans_for_facet_test(agent, spans)

    # Request range for app-1 only
    resp = await agent.post(
        "/api/unstable/llm-obs-query-rewriter/facet_range_info",
        json={
            "facet_range_info": {
                "path": "@duration",
                "search": {"query": "@ml_app:app-1"},
            }
        },
    )
    assert resp.status == 200

    data = await resp.json()
    # Should only include app-1 spans (1s and 2s)
    assert data["result"]["min"] == 1000000000
    assert data["result"]["max"] == 2000000000


# Time window tests


def test_parse_time_window():
    now = 1_700_000_000_000
    assert parse_time_window(None, now) is None
    assert parse_time_window({"from": 1000, "to": 2000}, now) == (1000 * 10**6, 2000 * 10**6 + 999_999)
    assert parse_time_window({"from": "now-900s", "to": "now"}, now) == (
        (now - 900_000) * 10**6,
        now * 10**6 + 999_999,
    )
    assert parse_time_window({"from": "now-2d/d"}, now)[0] == (now - 2 * 86_400_000) * 10**6
    assert parse_time_window({"from": "garbage"}, now) is None


async def _spans_at_ages(agent, ages_minutes):
    now_ns = time.time_ns()
    spans = []
    for i, age in enumerate(ages_minutes):
        span = _create_span_for_facet_test(i + 1, 900 + i, ml_app=f"app-{age}m")
        span["start_ns"] = now_ns - age * 60 * 10**9
        spans.append(span)
    await _submit_spans_for_facet_test(agent, spans)


async def test_list_honours_time_window(agent):
    await _spans_at_ages(agent, [1, 30, 120])
    for time_cfg, expected in [
        ({"from": "now-900s", "to": "now"}, {"app-1m"}),
        ({"from": int(time.time() * 1000) - 60 * 60_000, "to": int(time.time() * 1000)}, {"app-1m", "app-30m"}),
        (None, {"app-1m", "app-30m", "app-120m"}),
    ]:
        body = {"list": {"limit": 100, "search": {"query": ""}}}
        if time_cfg is not None:
            body["list"]["time"] = time_cfg
        resp = await agent.post("/api/unstable/llm-obs-query-rewriter/list?type=llmobs", json=body)
        assert resp.status == 200, await resp.text()
        events = (await resp.json())["result"]["events"]
        assert {e["event"]["custom"]["ml_app"] for e in events} == expected, time_cfg


async def test_aggregate_and_facets_honour_time_window(agent):
    await _spans_at_ages(agent, [1, 120])
    window = {"from": "now-3600s", "to": "now"}
    resp = await agent.post(
        "/api/v1/logs-analytics/aggregate?type=llmobs",
        json={
            "aggregate": {
                "time": window,
                "search": {"query": ""},
                "groupBy": [{"field": {"id": "@ml_app", "output": "ml_app", "limit": 10}}],
                "compute": [{"total": {"aggregation": "count", "output": "c"}}],
            }
        },
    )
    assert resp.status == 200, await resp.text()
    assert [v["by"]["ml_app"] for v in (await resp.json())["result"]["values"]] == ["app-1m"]

    resp = await agent.post(
        "/api/unstable/llm-obs-query-rewriter/facet_info",
        json={"facet_info": {"path": "@ml_app", "limit": 10, "time": window, "search": {"query": ""}}},
    )
    assert {f["field"] for f in (await resp.json())["result"]["fields"]} == {"app-1m"}

    resp = await agent.post(
        "/api/unstable/llm-obs-query-rewriter/facet_range_info",
        json={"facet_range_info": {"path": "@duration", "time": {"from": "now-300s"}, "search": {"query": ""}}},
    )
    result = (await resp.json())["result"]
    assert (result["min"], result["max"]) == (1_000_000_000, 1_000_000_000)
