import gzip
import json
import os
import subprocess
import tempfile

from aiohttp import web
import msgpack
import pytest

from lapdog.claude_hooks import ClaudeHooksAPI
from lapdog.claude_link_tracker import ClaudeLinkTracker
from lapdog.claude_proxy import ClaudeProxyAPI
from lapdog.claude_proxy import _approved_auto_reviews
from lapdog.claude_proxy import _extract_response_from_sse


@pytest.fixture
def agent(lapdog_agent):
    return lapdog_agent


async def _post_hook(agent, event):
    return await agent.post(
        "/claude/hooks",
        headers={"Content-Type": "application/json"},
        data=json.dumps(event),
    )


async def test_hook_endpoint_returns_ok(agent):
    resp = await _post_hook(
        agent,
        {
            "session_id": "sess-1",
            "hook_event_name": "Notification",
            "message": "hello",
        },
    )
    assert resp.status == 200
    body = await resp.json()
    assert body["status"] == "ok"


async def test_claude_proxy_forwards_gzip_request_body_decompressed(agent, aiohttp_server):
    seen = {}

    async def handle(request):
        seen["content_encoding"] = request.headers.get("Content-Encoding")
        seen["body"] = await request.json()
        return web.json_response(
            {
                "id": "msg_1",
                "type": "message",
                "role": "assistant",
                "model": "claude-test",
                "content": [{"type": "text", "text": "OK"}],
                "usage": {"input_tokens": 1, "output_tokens": 1},
            }
        )

    upstream_app = web.Application()
    upstream_app.router.add_post("/v1/messages", handle)
    upstream = await aiohttp_server(upstream_app)
    request_body = {"model": "claude-test", "messages": [{"role": "user", "content": "hello"}]}

    resp = await agent.post(
        "/claude/proxy/v1/messages",
        headers={
            "Content-Type": "application/json",
            "Content-Encoding": "gzip",
            "X-DDAPM-Upstream": str(upstream.make_url("")).rstrip("/"),
        },
        data=gzip.compress(json.dumps(request_body).encode()),
    )

    assert resp.status == 200, await resp.text()
    assert seen["content_encoding"] is None
    assert seen["body"] == request_body


@pytest.mark.parametrize(
    "streaming,compressed_hex",
    [
        (
            False,
            "1bd700601c076eac789bc3452a1906e274d79fdf43fc4e91a2b6c860dab17687ac755864fa0688e56e6fafcf0f467fb75f90d58240"
            "5b5b20907006e90d2f76b8b584ecf338290ade78e4ea9eb510f9370375e0bc7b2df704381076b9eb39d496b440363fd867370c1f"
            "9428fed2b8c5e447f03cd2279b57d1f83bb02e7c246bdb77a437d1217c619f8a2a8d03",
        ),
        (
            True,
            "1ba902288cd463ad30dac9f7dbd657e2cfe06da922778e79e22d40fca79bc0c72714704cffbfc6d2ed6302df042aca38b00029db9"
            "644513f7f23c28dd2e4a604fb0eec9abba5ba511063e41fa3029d4f9307637b0665efe35d27240047296513c9fb58d3b7e704759c"
            "5fdc6a3e1fd2373c2d397a859b2ec1b712fa4be574e00197d5f3f85e1285703c957283ea86b07be5cd09112283f1aa5221b2d904"
            "509e48c564f32ea949465723b910794ae05308c7d83ebb546408e097f1b73288de1bd3cd71163c31cec5a627d5e0198be1b3ddd3eb"
            "5a64cc7d062102",
        ),
    ],
    ids=["json", "sse"],
)
async def test_claude_proxy_decodes_brotli_response(agent, aiohttp_server, streaming, compressed_hex):
    message = {
        "id": "msg_brotli",
        "type": "message",
        "role": "assistant",
        "model": "claude-test",
        "content": [{"type": "text", "text": "Hello world"}],
        "usage": {"input_tokens": 12, "output_tokens": 3},
        "stop_reason": "end_turn",
    }
    events = [
        (
            "message_start",
            {"message": {**message, "content": [], "usage": {"input_tokens": 12, "output_tokens": 0}}},
        ),
        ("content_block_start", {"index": 0, "content_block": {"type": "text", "text": ""}}),
        ("content_block_delta", {"index": 0, "delta": {"type": "text_delta", "text": "Hello "}}),
        ("content_block_delta", {"index": 0, "delta": {"type": "text_delta", "text": "world"}}),
        ("content_block_stop", {"index": 0}),
        ("message_delta", {"delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 3}}),
        ("message_stop", {}),
    ]
    if streaming:
        expected = "".join(f"event: {event}\ndata: {json.dumps(data)}\n\n" for event, data in events).encode()
    else:
        expected = json.dumps(message).encode()
    # Fixed compressed bodies let this test expose a missing decoder without importing one.
    compressed = bytes.fromhex(compressed_hex)
    content_type = "text/event-stream" if streaming else "application/json"

    async def handle(request):
        assert request.headers["Accept-Encoding"] == "br"
        response = web.StreamResponse(
            headers={
                "Content-Type": content_type,
                "Content-Encoding": "br",
                "Content-Length": str(len(compressed)),
            }
        )
        await response.prepare(request)
        for offset in range(0, len(compressed), 17):
            await response.write(compressed[offset : offset + 17])
        await response.write_eof()
        return response

    upstream_app = web.Application()
    upstream_app.router.add_post("/v1/messages", handle)
    upstream = await aiohttp_server(upstream_app)
    resp = await agent.post(
        "/claude/proxy/v1/messages",
        headers={"Accept-Encoding": "br", "X-DDAPM-Upstream": str(upstream.make_url("")).rstrip("/")},
        json={"model": "claude-test", "stream": streaming, "messages": [{"role": "user", "content": "hello"}]},
        auto_decompress=False,
    )

    assert resp.status == 200, await resp.text()
    assert await resp.read() == expected
    assert resp.headers["Content-Type"] == content_type
    assert "Content-Encoding" not in resp.headers
    if streaming:
        assert "Content-Length" not in resp.headers
    else:
        assert resp.content_length == len(expected)

    spans_resp = await agent.get("/claude/hooks/spans")
    spans = (await spans_resp.json())["spans"]
    assert len(spans) == 1
    span = spans[0]
    assert span["meta"]["span"]["kind"] == "llm"
    assert span["metrics"]["input_tokens"] == 12
    assert span["metrics"]["output_tokens"] == 3
    assert span["metrics"]["total_tokens"] == 15
    assert span["duration"] > 0
    assert span["meta"]["output"]["messages"] == [{"role": "assistant", "content": "Hello world"}]


def test_claude_auto_review_requires_explicit_allow_for_matching_tool():
    request = {"safeguards": [{"type": "dangerous_tool_use"}]}
    response = {
        "content": [{"type": "tool_use", "id": "toolu_1", "name": "Bash"}],
        "safeguard_results": [
            {
                "type": "dangerous_tool_use",
                "status": {
                    "type": "available",
                    "tool_uses": {
                        "toolu_1": {"type": "evaluated", "outcome": "not_flagged"},
                        "toolu_2": {"type": "evaluated", "outcome": "flagged"},
                    },
                },
            },
        ],
    }
    assert _approved_auto_reviews(request, response) == [
        {
            "outcome": "allow",
            "risk_level": "",
            "explanation": "",
            "usage": {
                "estimated_total_cost": None,
                "estimated_total_cost_usd": None,
                "estimated_cost_model": None,
            },
            "tool_id": "toolu_1",
        }
    ]
    assert _approved_auto_reviews(request, {**response, "content": []}) == _approved_auto_reviews(request, response)
    assert not _approved_auto_reviews({}, response)
    assert not _approved_auto_reviews(request, {**response, "safeguard_results": []})
    assert not _approved_auto_reviews(request, {**response, "safeguard_results": [{"decision": "allow"}]})
    assert not _approved_auto_reviews(
        request,
        {
            **response,
            "safeguard_results": [
                {
                    "type": "dangerous_tool_use",
                    "status": {
                        "type": "available",
                        "tool_uses": {"toolu_1": {"type": "evaluated", "outcome": "flagged"}},
                    },
                }
            ],
        },
    )


def test_claude_auto_review_from_stream_attaches_only_to_tool_span():
    events = [
        {"event": "message_start", "data": {"message": {"model": "claude-sonnet-5", "usage": {}}}},
        {
            "event": "content_block_start",
            "data": {"index": 0, "content_block": {"type": "tool_use", "id": "toolu_1", "name": "Bash"}},
        },
        {"event": "content_block_stop", "data": {"index": 0}},
        {
            "event": "message_delta",
            "data": {
                "delta": {
                    "safeguard_results": [
                        {
                            "type": "dangerous_tool_use",
                            "status": {
                                "type": "available",
                                "tool_uses": {"toolu_1": {"type": "evaluated", "outcome": "not_flagged"}},
                            },
                        }
                    ]
                }
            },
        },
    ]
    response = _extract_response_from_sse(events)
    review = _approved_auto_reviews({"safeguards": [{"type": "dangerous_tool_use"}]}, response)[0]
    hooks = ClaudeHooksAPI()
    session = hooks._get_or_create_session("claude-review")
    hooks.record_claude_auto_review(review)
    hooks._handle_pre_tool_use("claude-review", {"tool_name": "Bash", "tool_use_id": "toolu_1"})
    hooks._handle_post_tool_use("claude-review", {"tool_name": "Bash", "tool_use_id": "toolu_1"})
    tool = next(span for span in hooks._assembled_spans if span["meta"]["span"]["kind"] == "tool")
    assert tool["meta"]["metadata"]["_dd"]["auto_reviews"] == [review]
    assert tool["session_id"] == session.session_id

    late_hooks = ClaudeHooksAPI()
    late_hooks._handle_pre_tool_use("claude-review-late", {"tool_name": "Bash", "tool_use_id": "toolu_1"})
    late_hooks._handle_post_tool_use("claude-review-late", {"tool_name": "Bash", "tool_use_id": "toolu_1"})
    late_hooks.record_claude_auto_review(review)
    late_tool = next(span for span in late_hooks._assembled_spans if span["meta"]["span"]["kind"] == "tool")
    assert late_tool["meta"]["metadata"]["_dd"]["auto_reviews"] == [review]


async def test_hook_missing_session_id(agent):
    resp = await _post_hook(agent, {"hook_event_name": "Notification"})
    assert resp.status == 400
    body = await resp.json()
    assert "session_id" in body["error"]


async def test_trace_forwarding_chunks_payloads_at_twenty_spans(monkeypatch):
    cases = [
        (20, [20]),
        (21, [20, 1]),
        (45, [20, 20, 5]),
    ]
    for span_count, expected_chunk_sizes in cases:
        hooks = ClaudeHooksAPI()
        session = hooks._get_or_create_session(f"chunk-session-{span_count}")
        trace_id = f"chunk-trace-{span_count}"
        session.trace_id = trace_id
        hooks._assembled_spans = [
            {
                "span_id": str(index),
                "trace_id": trace_id,
                "tags": [],
            }
            for index in range(span_count)
        ]
        posted_payloads = []
        descriptions = []

        monkeypatch.setattr(
            hooks,
            "_resolve_backend_target",
            lambda *args, **kwargs: ("http://backend.example/api/v2/llmobs", {"Content-Type": "application/msgpack"}),
        )

        async def fake_post_to_backend(url, headers, data, description):
            assert url == "http://backend.example/api/v2/llmobs"
            assert headers["Content-Type"] == "application/msgpack"
            posted_payloads.append(msgpack.unpackb(gzip.decompress(data), raw=False))
            descriptions.append(description)

        monkeypatch.setattr(hooks, "_post_to_backend", fake_post_to_backend)

        await hooks._forward_trace_to_backend(session.session_id)

        assert [len(payload["spans"]) for payload in posted_payloads] == expected_chunk_sizes
        assert all(payload["_dd.stage"] == "raw" for payload in posted_payloads)
        assert all(payload["event_type"] == "span" for payload in posted_payloads)
        forwarded_spans = [span for payload in posted_payloads for span in payload["spans"]]
        assert [span["span_id"] for span in forwarded_spans] == [str(index) for index in range(span_count)]
        assert all("lapdog_forwarded:true" in span["tags"] for span in forwarded_spans)
        assert all("lapdog_forwarded:true" not in span["tags"] for span in hooks._assembled_spans)
        if span_count <= 20:
            assert all("(chunk " not in description for description in descriptions)
        else:
            assert all(
                f"chunk {index + 1}/{len(expected_chunk_sizes)}" in description
                for index, description in enumerate(descriptions)
            )


async def test_session_tags_apply_to_existing_and_future_spans(agent):
    session_id = "sess-custom-tags"
    session_token = "launch-token"
    custom_tags = {
        "dd_auto_experiment_id": "c0817213-61d4-43d6-8261-050d7560011a",
        "iteration": "2",
    }

    await _post_hook(
        agent,
        {
            "session_id": session_id,
            "hook_event_name": "SessionStart",
            "lapdog_session_token": session_token,
        },
    )
    await _post_hook(
        agent,
        {
            "session_id": session_id,
            "hook_event_name": "UserPromptSubmit",
            "prompt": "tag this session",
        },
    )

    response = await agent.post(
        "/claude/hooks/session/tags",
        headers={"X-Lapdog-Session-Token": session_token},
        json={"tags": custom_tags},
    )
    assert response.status == 200, await response.text()

    await _post_hook(
        agent,
        {
            "session_id": session_id,
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_use_id": "tool-after-tags",
            "tool_input": {"command": "pwd"},
        },
    )
    await _post_hook(
        agent,
        {
            "session_id": session_id,
            "hook_event_name": "PostToolUse",
            "tool_name": "Bash",
            "tool_use_id": "tool-after-tags",
            "tool_response": "/tmp",
        },
    )

    response = await agent.get("/claude/hooks/spans")
    spans = [span for span in (await response.json())["spans"] if span.get("session_id") == session_id]
    assert len(spans) >= 2
    for span in spans:
        assert "dd_auto_experiment_id:c0817213-61d4-43d6-8261-050d7560011a" in span["tags"]
        assert "iteration:2" in span["tags"]


async def test_session_tags_queue_until_hook_registers_launch_token(agent):
    session_id = "sess-queued-tags"
    session_token = "queued-launch-token"
    response = await agent.post(
        "/claude/hooks/session/tags",
        headers={"X-Lapdog-Session-Token": session_token},
        json={"tags": {"iteration": "2"}},
    )
    assert response.status == 200
    assert (await response.json())["session_ids"] == []

    await _post_hook(
        agent,
        {
            "session_id": session_id,
            "hook_event_name": "SessionStart",
            "lapdog_session_token": session_token,
        },
    )
    await _post_hook(
        agent,
        {
            "session_id": session_id,
            "hook_event_name": "UserPromptSubmit",
            "prompt": "use queued tags",
        },
    )

    response = await agent.get("/claude/hooks/spans")
    spans = [span for span in (await response.json())["spans"] if span.get("session_id") == session_id]
    assert spans
    assert all("iteration:2" in span["tags"] for span in spans)

    second_session_id = "sess-after-queued-tags"
    await _post_hook(
        agent,
        {
            "session_id": second_session_id,
            "hook_event_name": "SessionStart",
            "lapdog_session_token": session_token,
        },
    )
    await _post_hook(
        agent,
        {
            "session_id": second_session_id,
            "hook_event_name": "UserPromptSubmit",
            "prompt": "do not reuse consumed queued tags",
        },
    )
    response = await agent.get("/claude/hooks/spans")
    second_session_spans = [
        span for span in (await response.json())["spans"] if span.get("session_id") == second_session_id
    ]
    assert second_session_spans
    assert all("iteration:2" not in span["tags"] for span in second_session_spans)

    response = await agent.get("/claude/hooks/raw")
    raw_events = (await response.json())["events"]
    assert all("lapdog_session_token" not in event for event in raw_events)


async def test_session_tags_reject_ambiguous_launch_token(agent):
    session_token = "shared-launch-token"
    session_ids = ["shared-session-a", "shared-session-b"]
    for session_id in session_ids:
        await _post_hook(
            agent,
            {
                "session_id": session_id,
                "hook_event_name": "SessionStart",
                "lapdog_session_token": session_token,
            },
        )
        await _post_hook(
            agent,
            {
                "session_id": session_id,
                "hook_event_name": "UserPromptSubmit",
                "prompt": session_id,
            },
        )

    response = await agent.post(
        "/lapdog/session/tags",
        headers={"X-Lapdog-Session-Token": session_token},
        json={"tags": {"iteration": "2"}},
    )
    assert response.status == 409
    assert (await response.json())["session_ids"] == session_ids

    response = await agent.get("/claude/hooks/spans")
    spans = [span for span in (await response.json())["spans"] if span.get("session_id") in session_ids]
    assert spans
    assert all("iteration:2" not in span["tags"] for span in spans)


async def test_session_tags_reject_session_registered_to_another_launch_token(agent):
    session_id = "session-owned-by-another-token"
    await _post_hook(
        agent,
        {
            "session_id": session_id,
            "hook_event_name": "SessionStart",
            "lapdog_session_token": "owner-token",
        },
    )
    await _post_hook(
        agent,
        {
            "session_id": session_id,
            "hook_event_name": "UserPromptSubmit",
            "prompt": "keep this session isolated",
        },
    )

    response = await agent.post(
        "/lapdog/session/tags",
        headers={"X-Lapdog-Session-Token": "unrelated-token"},
        json={
            "session_id": session_id,
            "tags": {"iteration": "2"},
        },
    )
    assert response.status == 409

    response = await agent.get("/claude/hooks/spans")
    spans = [span for span in (await response.json())["spans"] if span.get("session_id") == session_id]
    assert spans
    assert all("iteration:2" not in span["tags"] for span in spans)


async def test_session_tags_reject_reserved_identity_keys(agent):
    session_id = "session-reserved-tags"
    session_token = "reserved-tags-token"
    await _post_hook(
        agent,
        {
            "session_id": session_id,
            "hook_event_name": "SessionStart",
            "lapdog_session_token": session_token,
        },
    )
    await _post_hook(
        agent,
        {
            "session_id": session_id,
            "hook_event_name": "UserPromptSubmit",
            "prompt": "preserve identity tags",
        },
    )

    response = await agent.post(
        "/lapdog/session/tags",
        headers={"X-Lapdog-Session-Token": session_token},
        json={"tags": {"service": "wrong-service", "session_id": "wrong-session"}},
    )
    assert response.status == 400
    assert "reserved tag keys" in (await response.json())["error"]

    response = await agent.get("/claude/hooks/spans")
    spans = [span for span in (await response.json())["spans"] if span.get("session_id") == session_id]
    assert spans
    assert all("service:wrong-service" not in span["tags"] for span in spans)
    assert all("session_id:wrong-session" not in span["tags"] for span in spans)


async def test_session_tags_require_launch_token(agent):
    response = await agent.post(
        "/claude/hooks/session/tags",
        json={"tags": {"iteration": "2"}},
    )
    assert response.status == 404


async def test_hook_session_creates_agent_span(agent):
    session_id = "sess-agent-span"

    await _post_hook(agent, {"session_id": session_id, "hook_event_name": "SessionStart"})
    await _post_hook(agent, {"session_id": session_id, "hook_event_name": "Stop"})

    resp = await agent.get("/claude/hooks/spans")
    assert resp.status == 200
    body = await resp.json()
    spans = body["spans"]

    root_spans = [s for s in spans if s["parent_id"] == "undefined"]
    assert len(root_spans) == 1

    root = root_spans[0]
    assert root["name"] == "claude-code-request"
    assert root["meta"]["span"]["kind"] == "agent"
    assert root["duration"] >= 0
    assert root["trace_id"]

    # Verify span appears in LLMObs query API
    resp = await agent.post(
        "/api/unstable/llm-obs-query-rewriter/list?type=llmobs",
        json={"list": {"limit": 100, "search": {"query": ""}}},
    )
    assert resp.status == 200
    data = await resp.json()
    events = data["result"]["events"]
    trace_ids = {e["event"]["trace_id"] for e in events}
    assert root["trace_id"] in trace_ids


async def test_backfill_session_is_idempotent_for_same_session(agent):
    payload = {
        "session_id": "sess-backfill-once",
        "cwd": "/p",
        "entries": [
            {
                "type": "user",
                "timestamp": "2026-05-11T12:00:00.000Z",
                "message": {"role": "user", "content": "do thing"},
            },
            {
                "type": "assistant",
                "timestamp": "2026-05-11T12:00:01.000Z",
                "message": {
                    "role": "assistant",
                    "model": "claude-opus-4-7",
                    "content": [{"type": "text", "text": "ok"}],
                },
            },
        ],
    }

    first = await agent.post(
        "/claude/hooks/backfill_session",
        headers={"Content-Type": "application/json"},
        data=json.dumps(payload),
    )
    assert first.status == 200
    first_body = await first.json()
    assert first_body["status"] == "ok"
    assert first_body["spans_created"] == 3

    second = await agent.post(
        "/claude/hooks/backfill_session",
        headers={"Content-Type": "application/json"},
        data=json.dumps(payload),
    )
    assert second.status == 200
    second_body = await second.json()
    assert second_body["status"] == "skipped"
    assert second_body["reason"] == "already_backfilled"

    resp = await agent.get("/claude/hooks/spans")
    spans = (await resp.json())["spans"]
    assert len([s for s in spans if s.get("session_id") == "sess-backfill-once"]) == 3


async def test_hook_tool_use_creates_tool_span(agent):
    session_id = "sess-tool-span"

    await _post_hook(agent, {"session_id": session_id, "hook_event_name": "SessionStart"})
    await _post_hook(
        agent,
        {
            "session_id": session_id,
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_use_id": "tool-1",
            "tool_input": {"command": "ls"},
        },
    )
    await _post_hook(
        agent,
        {
            "session_id": session_id,
            "hook_event_name": "PostToolUse",
            "tool_name": "Bash",
            "tool_use_id": "tool-1",
            "tool_response": "file1.txt\nfile2.txt",
        },
    )
    await _post_hook(agent, {"session_id": session_id, "hook_event_name": "Stop"})

    resp = await agent.get("/claude/hooks/spans")
    body = await resp.json()
    spans = body["spans"]

    tool_spans = [s for s in spans if s["meta"]["span"]["kind"] == "tool"]
    assert len(tool_spans) == 1

    tool = tool_spans[0]
    assert tool["name"] == "Bash - ls"
    assert tool["duration"] >= 0
    assert "ls" in tool["meta"]["input"]["value"]
    assert "file1.txt" in tool["meta"]["output"]["value"]

    # Root agent span output comes from transcript (no transcript in tests, so empty)
    root_spans = [s for s in spans if s["parent_id"] == "undefined"]
    assert len(root_spans) == 1

    # Non-instrumented sessions (default) don't produce step spans — the tool
    # parents directly to the root agent.
    step_spans = [s for s in spans if s["meta"]["span"]["kind"] == "step"]
    assert step_spans == []
    assert tool["parent_id"] == root_spans[0]["span_id"]


async def test_claude_project_metadata_from_hook_cwd(agent, tmp_path, monkeypatch):
    from lapdog.coding_agent_metadata import _local_git_metadata

    monkeypatch.delenv("DD_GIT_REPOSITORY_URL", raising=False)
    _local_git_metadata.cache_clear()
    subprocess.run(["git", "init"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(
        ["git", "remote", "add", "origin", "https://github.com/DataDog/claude-project.git"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
    )
    session_id = "sess-project-metadata"
    common = {"session_id": session_id, "cwd": str(tmp_path)}

    await _post_hook(agent, {**common, "hook_event_name": "SessionStart"})
    await _post_hook(agent, {**common, "hook_event_name": "UserPromptSubmit", "prompt": "list files"})
    await _post_hook(
        agent,
        {
            **common,
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_use_id": "tool-project-1",
            "tool_input": {"command": "ls"},
        },
    )
    await _post_hook(
        agent,
        {
            **common,
            "hook_event_name": "PostToolUse",
            "tool_name": "Bash",
            "tool_use_id": "tool-project-1",
            "tool_response": "README.md",
        },
    )
    await _post_hook(agent, {**common, "hook_event_name": "Stop"})

    resp = await agent.get("/claude/hooks/spans")
    assert resp.status == 200
    spans = [s for s in (await resp.json())["spans"] if s.get("session_id") == session_id]
    root = next(s for s in spans if s["parent_id"] == "undefined")
    tool = next(s for s in spans if s["meta"]["span"]["kind"] == "tool")

    for span in (root, tool):
        assert "project_name:claude-project" in span["tags"]
        assert "git.repository_url:github.com/DataDog/claude-project" in span["tags"]
        assert not any("commit" in tag for tag in span["tags"])
    assert root["meta"]["metadata"]["project_name"] == "claude-project"
    assert root["meta"]["metadata"]["git_repository_url"] == "github.com/DataDog/claude-project"


async def test_claude_spans_tagged_with_git_commit_sha(agent, tmp_path, monkeypatch):
    """Spans carry git.commit.sha for the same repo as the git.repository_url tag."""
    from lapdog.coding_agent_metadata import _local_git_metadata

    monkeypatch.delenv("DD_GIT_REPOSITORY_URL", raising=False)
    _local_git_metadata.cache_clear()

    def _git(*args):
        subprocess.run(["git", *args], cwd=tmp_path, check=True, capture_output=True, text=True)

    _git("init")
    _git("config", "user.email", "qa@local")
    _git("config", "user.name", "QA")
    _git("remote", "add", "origin", "https://github.com/DataDog/claude-project.git")
    (tmp_path / "README.md").write_text("# repo\n")
    _git("add", "-A")
    _git("commit", "-m", "initial commit")
    sha = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=tmp_path, check=True, capture_output=True, text=True
    ).stdout.strip()

    session_id = "sess-commit-sha"
    common = {"session_id": session_id, "cwd": str(tmp_path)}

    await _post_hook(agent, {**common, "hook_event_name": "SessionStart"})
    await _post_hook(agent, {**common, "hook_event_name": "UserPromptSubmit", "prompt": "list files"})
    await _post_hook(
        agent,
        {
            **common,
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_use_id": "tool-commit-1",
            "tool_input": {"command": "ls"},
        },
    )
    await _post_hook(
        agent,
        {
            **common,
            "hook_event_name": "PostToolUse",
            "tool_name": "Bash",
            "tool_use_id": "tool-commit-1",
            "tool_response": "README.md",
        },
    )
    await _post_hook(agent, {**common, "hook_event_name": "Stop"})

    resp = await agent.get("/claude/hooks/spans")
    assert resp.status == 200
    spans = [s for s in (await resp.json())["spans"] if s.get("session_id") == session_id]
    root = next(s for s in spans if s["parent_id"] == "undefined")
    tool = next(s for s in spans if s["meta"]["span"]["kind"] == "tool")

    for span in (root, tool):
        assert f"git.commit.sha:{sha}" in span["tags"]
        assert "git.repository_url:github.com/DataDog/claude-project" in span["tags"]


async def test_claude_project_metadata_updates_when_cwd_changes(agent, tmp_path, monkeypatch):
    """A hook posted with a new cwd mid-session should re-resolve project metadata."""
    from lapdog.coding_agent_metadata import _local_git_metadata

    monkeypatch.delenv("DD_GIT_REPOSITORY_URL", raising=False)
    _local_git_metadata.cache_clear()

    repo_a = tmp_path / "repo-a"
    repo_b = tmp_path / "repo-b"
    repo_a.mkdir()
    repo_b.mkdir()
    for repo, remote in (
        (repo_a, "https://github.com/DataDog/repo-a.git"),
        (repo_b, "https://github.com/DataDog/repo-b.git"),
    ):
        subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
        subprocess.run(["git", "remote", "add", "origin", remote], cwd=repo, check=True, capture_output=True)

    session_id = "sess-cwd-change"

    await _post_hook(agent, {"session_id": session_id, "hook_event_name": "SessionStart", "cwd": str(repo_a)})
    await _post_hook(
        agent,
        {"session_id": session_id, "hook_event_name": "UserPromptSubmit", "cwd": str(repo_a), "prompt": "first"},
    )
    await _post_hook(agent, {"session_id": session_id, "hook_event_name": "Stop", "cwd": str(repo_a)})
    # Second turn — cwd switches to a different repo.
    await _post_hook(
        agent,
        {"session_id": session_id, "hook_event_name": "UserPromptSubmit", "cwd": str(repo_b), "prompt": "second"},
    )
    await _post_hook(agent, {"session_id": session_id, "hook_event_name": "Stop", "cwd": str(repo_b)})

    resp = await agent.get("/claude/hooks/spans")
    assert resp.status == 200
    spans = [s for s in (await resp.json())["spans"] if s.get("session_id") == session_id]
    roots = [s for s in spans if s["parent_id"] == "undefined"]
    assert len(roots) == 2
    roots.sort(key=lambda s: s["start_ns"])
    assert "project_name:repo-a" in roots[0]["tags"]
    assert "git.repository_url:github.com/DataDog/repo-a" in roots[0]["tags"]
    assert "project_name:repo-b" in roots[1]["tags"]
    assert "git.repository_url:github.com/DataDog/repo-b" in roots[1]["tags"]


async def test_hook_subagent_creates_nested_agent(agent):
    session_id = "sess-subagent"

    await _post_hook(agent, {"session_id": session_id, "hook_event_name": "SessionStart"})

    # Start a subagent
    await _post_hook(
        agent,
        {
            "session_id": session_id,
            "hook_event_name": "SubagentStart",
            "agent_type": "explore-agent",
        },
    )

    # Tool use inside subagent
    await _post_hook(
        agent,
        {
            "session_id": session_id,
            "hook_event_name": "PreToolUse",
            "tool_name": "Read",
            "tool_use_id": "tool-sub-1",
            "tool_input": {"file_path": "/foo/bar.py"},
        },
    )
    await _post_hook(
        agent,
        {
            "session_id": session_id,
            "hook_event_name": "PostToolUse",
            "tool_name": "Read",
            "tool_use_id": "tool-sub-1",
            "tool_response": "contents",
        },
    )

    # Stop subagent
    await _post_hook(agent, {"session_id": session_id, "hook_event_name": "SubagentStop"})

    await _post_hook(agent, {"session_id": session_id, "hook_event_name": "Stop"})

    resp = await agent.get("/claude/hooks/spans")
    body = await resp.json()
    spans = body["spans"]

    # Should have: tool (Read), agent (explore-agent), root agent
    tool_spans = [s for s in spans if s["meta"]["span"]["kind"] == "tool"]
    agent_spans = [s for s in spans if s["meta"]["span"]["kind"] == "agent"]

    assert len(tool_spans) == 1
    assert len(agent_spans) == 2  # subagent + root

    tool = tool_spans[0]
    subagent = [s for s in agent_spans if s["name"] == "explore-agent"][0]
    root = [s for s in agent_spans if s["parent_id"] == "undefined"][0]

    # Tool's parent should be the subagent, not the root
    assert tool["parent_id"] == subagent["span_id"]
    # Subagent's parent should be the root
    assert subagent["parent_id"] == root["span_id"]


async def test_hook_trace_endpoint(agent):
    session_id = "sess-trace-ep"

    await _post_hook(agent, {"session_id": session_id, "hook_event_name": "SessionStart"})
    await _post_hook(
        agent,
        {
            "session_id": session_id,
            "hook_event_name": "PreToolUse",
            "tool_name": "Grep",
            "tool_use_id": "tool-t-1",
            "tool_input": {},
        },
    )
    await _post_hook(
        agent,
        {
            "session_id": session_id,
            "hook_event_name": "PostToolUse",
            "tool_name": "Grep",
            "tool_use_id": "tool-t-1",
            "tool_response": "match",
        },
    )
    await _post_hook(agent, {"session_id": session_id, "hook_event_name": "Stop"})

    # Get sessions to find the trace_id
    resp = await agent.get("/claude/hooks/sessions")
    body = await resp.json()
    session_info = [s for s in body["sessions"] if s["session_id"] == session_id][0]
    trace_id = session_info["trace_id"]

    # Query the trace endpoint
    resp = await agent.get(f"/api/ui/llm-obs/v1/trace/{trace_id}")
    assert resp.status == 200
    data = await resp.json()

    assert "data" in data
    attrs = data["data"]["attributes"]
    assert attrs["root_id"] is not None
    assert len(attrs["spans"]) >= 2  # root + tool


async def test_hook_user_prompt_annotates_session(agent):
    session_id = "sess-prompt"

    await _post_hook(agent, {"session_id": session_id, "hook_event_name": "SessionStart"})
    await _post_hook(
        agent,
        {
            "session_id": session_id,
            "hook_event_name": "UserPromptSubmit",
            "user_prompt": "Fix the bug in auth.py",
        },
    )
    await _post_hook(agent, {"session_id": session_id, "hook_event_name": "Stop"})

    resp = await agent.get("/claude/hooks/spans")
    body = await resp.json()
    spans = body["spans"]

    root_spans = [s for s in spans if s["parent_id"] == "undefined"]
    assert len(root_spans) == 1

    root = root_spans[0]
    assert "Fix the bug in auth.py" in root["meta"]["input"]["value"]


class _FakeClock:
    def __init__(self, monkeypatch, ns):
        self.ns = ns
        monkeypatch.setattr("lapdog.claude_hooks.monotonic_wall_ns", lambda: self.ns)


def _root_span(hooks, session_id):
    (root,) = [
        s for s in hooks._assembled_spans if s.get("session_id") == session_id and s.get("parent_id") == "undefined"
    ]
    return root


def _proxy_llm_span(proxy, session, start_ns, duration_ns=500):
    span = proxy._create_llm_span(
        session,
        {"model": "claude-haiku-4-5", "messages": [{"role": "user", "content": "warmup"}]},
        {"model": "claude-haiku-4-5", "usage": {"input_tokens": 1, "output_tokens": 1}, "content": []},
        start_ns=start_ns,
        duration_ns=duration_ns,
    )
    proxy._hooks_api._append_span(span)
    return span


def test_first_turn_excludes_idle_time_before_first_prompt(monkeypatch):
    hooks = ClaudeHooksAPI()
    session_id = "sess-first-turn-start"
    clock = _FakeClock(monkeypatch, 1_000)

    hooks._dispatch_hook({"session_id": session_id, "hook_event_name": "SessionStart"})
    clock.ns = 5_000
    hooks._dispatch_hook({"session_id": session_id, "hook_event_name": "UserPromptSubmit", "user_prompt": "hi"})
    clock.ns = 6_000
    hooks._dispatch_hook({"session_id": session_id, "hook_event_name": "Stop"})

    root = _root_span(hooks, session_id)
    assert root["start_ns"] == 5_000
    assert root["duration"] == 1_000


def test_first_turn_contains_proxy_spans_recorded_before_first_prompt(monkeypatch):
    hooks = ClaudeHooksAPI()
    proxy = ClaudeProxyAPI(hooks_api=hooks, link_tracker=ClaudeLinkTracker())
    session_id = "sess-first-turn-early-llm"
    clock = _FakeClock(monkeypatch, 1_000)

    hooks._dispatch_hook({"session_id": session_id, "hook_event_name": "SessionStart"})
    _proxy_llm_span(proxy, hooks._sessions[session_id], start_ns=2_000)
    clock.ns = 5_000
    hooks._dispatch_hook({"session_id": session_id, "hook_event_name": "UserPromptSubmit", "user_prompt": "hi"})
    clock.ns = 6_000
    hooks._dispatch_hook({"session_id": session_id, "hook_event_name": "Stop"})

    root = _root_span(hooks, session_id)
    assert root["start_ns"] == 2_000
    assert root["duration"] == 4_000


def test_first_turn_contains_proxy_request_in_flight_at_first_prompt(monkeypatch):
    hooks = ClaudeHooksAPI()
    proxy = ClaudeProxyAPI(hooks_api=hooks, link_tracker=ClaudeLinkTracker())
    session_id = "sess-first-turn-in-flight-llm"
    clock = _FakeClock(monkeypatch, 1_000)

    hooks._dispatch_hook({"session_id": session_id, "hook_event_name": "SessionStart"})
    clock.ns = 5_000
    hooks._dispatch_hook({"session_id": session_id, "hook_event_name": "UserPromptSubmit", "user_prompt": "hi"})
    # Started at 2_000, before the prompt, but completes after it.
    _proxy_llm_span(proxy, hooks._sessions[session_id], start_ns=2_000, duration_ns=3_500)
    clock.ns = 6_000
    hooks._dispatch_hook({"session_id": session_id, "hook_event_name": "Stop"})

    root = _root_span(hooks, session_id)
    assert root["start_ns"] == 2_000
    assert root["duration"] == 4_000


def test_finished_turn_extends_to_contain_proxy_span_that_started_before_it(monkeypatch):
    hooks = ClaudeHooksAPI()
    proxy = ClaudeProxyAPI(hooks_api=hooks, link_tracker=ClaudeLinkTracker())
    session_id = "sess-first-turn-late-llm"
    clock = _FakeClock(monkeypatch, 1_000)

    hooks._dispatch_hook({"session_id": session_id, "hook_event_name": "SessionStart"})
    clock.ns = 5_000
    hooks._dispatch_hook({"session_id": session_id, "hook_event_name": "UserPromptSubmit", "user_prompt": "hi"})
    clock.ns = 6_000
    hooks._dispatch_hook({"session_id": session_id, "hook_event_name": "Stop"})
    _proxy_llm_span(proxy, hooks._sessions[session_id], start_ns=2_000, duration_ns=4_500)

    root = _root_span(hooks, session_id)
    assert root["start_ns"] == 2_000
    assert root["duration"] == 4_000


async def test_hook_agent_manifest(agent):
    session_id = "sess-manifest"

    await _post_hook(
        agent,
        {
            "session_id": session_id,
            "hook_event_name": "SessionStart",
            "model": "claude-sonnet-4-5-20250929",
        },
    )
    await _post_hook(
        agent,
        {
            "session_id": session_id,
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_use_id": "tool-m-1",
            "tool_input": {"command": "echo hi"},
        },
    )
    await _post_hook(
        agent,
        {
            "session_id": session_id,
            "hook_event_name": "PostToolUse",
            "tool_name": "Bash",
            "tool_use_id": "tool-m-1",
            "tool_response": "hi",
        },
    )
    await _post_hook(
        agent,
        {
            "session_id": session_id,
            "hook_event_name": "PreToolUse",
            "tool_name": "Read",
            "tool_use_id": "tool-m-2",
            "tool_input": {"file_path": "/tmp/x"},
        },
    )
    await _post_hook(
        agent,
        {
            "session_id": session_id,
            "hook_event_name": "PostToolUse",
            "tool_name": "Read",
            "tool_use_id": "tool-m-2",
            "tool_response": "contents",
        },
    )
    await _post_hook(agent, {"session_id": session_id, "hook_event_name": "Stop"})

    resp = await agent.get("/claude/hooks/spans")
    body = await resp.json()
    spans = body["spans"]

    root = [s for s in spans if s["parent_id"] == "undefined"][0]
    manifest = root["meta"]["metadata"]["_dd"]["agent_manifest"]

    assert manifest["name"] == "claude-code"
    assert manifest["model"] == "claude-sonnet-4-5-20250929"
    assert manifest["model_provider"] == "anthropic"

    tool_names = [t["name"] for t in manifest["tools"]]
    assert "Bash" in tool_names
    assert "Read" in tool_names

    assert root["meta"]["model_name"] == "claude-sonnet-4-5-20250929"
    assert root["meta"]["model_provider"] == "anthropic"


async def test_hook_console_output_on_agent_span(agent):
    session_id = "sess-console"

    # Create a fake transcript with a previous turn and a current turn
    transcript = tempfile.NamedTemporaryFile(mode="w", suffix=".jsonl", delete=False)
    try:
        # Previous turn (should NOT appear in output)
        transcript.write(
            json.dumps({"type": "user", "message": {"content": [{"type": "text", "text": "hello"}]}}) + "\n"
        )
        transcript.write(
            json.dumps(
                {
                    "type": "assistant",
                    "message": {
                        "content": [{"type": "text", "text": "Hi there! How can I help?"}],
                    },
                }
            )
            + "\n"
        )
        # Tool result (type=user but NOT a prompt — should not reset the boundary)
        transcript.write(
            json.dumps(
                {
                    "type": "user",
                    "message": {
                        "content": [{"type": "tool_result", "tool_use_id": "x", "content": "ok"}],
                    },
                }
            )
            + "\n"
        )
        # Current turn — last user prompt
        transcript.write(
            json.dumps({"type": "user", "message": {"content": [{"type": "text", "text": "fix the bug"}]}}) + "\n"
        )
        transcript.write(
            json.dumps(
                {
                    "type": "assistant",
                    "message": {
                        "content": [
                            {"type": "text", "text": "Let me read that file for you."},
                            {"type": "tool_use", "name": "Read", "input": {}},
                        ],
                    },
                }
            )
            + "\n"
        )
        transcript.write(
            json.dumps(
                {
                    "type": "assistant",
                    "message": {
                        "content": [{"type": "text", "text": "Done! The bug is fixed."}],
                    },
                }
            )
            + "\n"
        )
        transcript.flush()
        transcript_path = transcript.name
        transcript.close()

        await _post_hook(agent, {"session_id": session_id, "hook_event_name": "SessionStart"})
        await _post_hook(
            agent, {"session_id": session_id, "hook_event_name": "Stop", "transcript_path": transcript_path}
        )

        resp = await agent.get("/claude/hooks/spans")
        body = await resp.json()
        spans = body["spans"]

        root = [s for s in spans if s["parent_id"] == "undefined" and s["trace_id"]][0]
        output = root["meta"]["output"]["value"]

        # Only output after the last prompt should appear
        assert "Let me read that file for you." in output
        assert "Done! The bug is fixed." in output
        # Previous turn's output should NOT appear
        assert "Hi there! How can I help?" not in output
    finally:
        os.unlink(transcript_path)


async def test_hook_tool_use_failure_creates_error_span(agent):
    session_id = "sess-tool-fail"

    await _post_hook(agent, {"session_id": session_id, "hook_event_name": "SessionStart"})
    await _post_hook(
        agent,
        {
            "session_id": session_id,
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_use_id": "tool-fail-1",
            "tool_input": {"command": "rm -rf /nonexistent"},
        },
    )
    await _post_hook(
        agent,
        {
            "session_id": session_id,
            "hook_event_name": "PostToolUseFailure",
            "tool_name": "Bash",
            "tool_use_id": "tool-fail-1",
            "error": "Command exited with non-zero status code 1",
            "is_interrupt": False,
        },
    )
    await _post_hook(agent, {"session_id": session_id, "hook_event_name": "Stop"})

    resp = await agent.get("/claude/hooks/spans")
    body = await resp.json()
    spans = body["spans"]

    tool_spans = [s for s in spans if s["meta"]["span"]["kind"] == "tool"]
    assert len(tool_spans) == 1

    tool = tool_spans[0]
    assert tool["status"] == "error"
    assert tool["meta"]["error"]["message"] == "Command exited with non-zero status code 1"
    assert "rm -rf /nonexistent" in tool["meta"]["input"]["value"]
    assert "non-zero status" in tool["meta"]["output"]["value"]
    assert tool["duration"] >= 0


async def test_hook_tool_use_failure_interrupt(agent):
    session_id = "sess-tool-interrupt"

    await _post_hook(agent, {"session_id": session_id, "hook_event_name": "SessionStart"})
    await _post_hook(
        agent,
        {
            "session_id": session_id,
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_use_id": "tool-int-1",
            "tool_input": {"command": "sleep 100"},
        },
    )
    await _post_hook(
        agent,
        {
            "session_id": session_id,
            "hook_event_name": "PostToolUseFailure",
            "tool_name": "Bash",
            "tool_use_id": "tool-int-1",
            "error": "User interrupted",
            "is_interrupt": True,
        },
    )
    await _post_hook(agent, {"session_id": session_id, "hook_event_name": "Stop"})

    resp = await agent.get("/claude/hooks/spans")
    body = await resp.json()
    spans = body["spans"]

    tool_spans = [s for s in spans if s["meta"]["span"]["kind"] == "tool"]
    assert len(tool_spans) == 1

    tool = tool_spans[0]
    assert tool["status"] == "error"
    assert tool["meta"]["error"]["type"] == "interrupt"


async def test_hook_sessions_endpoint(agent):
    session_id = "sess-list-test"

    await _post_hook(agent, {"session_id": session_id, "hook_event_name": "SessionStart"})

    resp = await agent.get("/claude/hooks/sessions")
    assert resp.status == 200
    body = await resp.json()
    session_ids = [s["session_id"] for s in body["sessions"]]
    assert session_id in session_ids


async def test_concurrent_subagents_parent_correctly(agent):
    """Two Task tools spawn sibling subagents — both should be parented to root, not each other."""
    session_id = "sess-concurrent"

    await _post_hook(agent, {"session_id": session_id, "hook_event_name": "SessionStart"})
    await _post_hook(
        agent,
        {
            "session_id": session_id,
            "hook_event_name": "UserPromptSubmit",
            "user_prompt": "Run two tasks concurrently",
        },
    )

    # Two PreToolUse(Task) fire before any SubagentStart — simulates concurrent dispatch
    await _post_hook(
        agent,
        {
            "session_id": session_id,
            "hook_event_name": "PreToolUse",
            "tool_name": "Task",
            "tool_use_id": "task-A",
            "tool_input": {"description": "search code", "prompt": "Search the codebase for foo"},
        },
    )
    await _post_hook(
        agent,
        {
            "session_id": session_id,
            "hook_event_name": "PreToolUse",
            "tool_name": "Task",
            "tool_use_id": "task-B",
            "tool_input": {"description": "read docs", "prompt": "Read the documentation for bar"},
        },
    )

    # SubagentStart for first agent (claims task-A)
    await _post_hook(
        agent,
        {
            "session_id": session_id,
            "hook_event_name": "SubagentStart",
            "agent_type": "explore-agent",
        },
    )

    # SubagentStart for second agent (claims task-B)
    await _post_hook(
        agent,
        {
            "session_id": session_id,
            "hook_event_name": "SubagentStart",
            "agent_type": "explore-agent",
        },
    )

    # Tool inside agent1
    await _post_hook(
        agent,
        {
            "session_id": session_id,
            "hook_event_name": "PreToolUse",
            "tool_name": "Grep",
            "tool_use_id": "tool-in-A",
            "tool_input": {"pattern": "foo"},
        },
    )
    await _post_hook(
        agent,
        {
            "session_id": session_id,
            "hook_event_name": "PostToolUse",
            "tool_name": "Grep",
            "tool_use_id": "tool-in-A",
            "tool_response": "found foo",
        },
    )

    # Tool inside agent2
    await _post_hook(
        agent,
        {
            "session_id": session_id,
            "hook_event_name": "PreToolUse",
            "tool_name": "Read",
            "tool_use_id": "tool-in-B",
            "tool_input": {"file_path": "/docs/bar.md"},
        },
    )
    await _post_hook(
        agent,
        {
            "session_id": session_id,
            "hook_event_name": "PostToolUse",
            "tool_name": "Read",
            "tool_use_id": "tool-in-B",
            "tool_response": "bar docs",
        },
    )

    # SubagentStop for agent2 (top of stack)
    await _post_hook(agent, {"session_id": session_id, "hook_event_name": "SubagentStop"})
    # SubagentStop for agent1
    await _post_hook(agent, {"session_id": session_id, "hook_event_name": "SubagentStop"})

    # PostToolUse for both Task tools
    await _post_hook(
        agent,
        {
            "session_id": session_id,
            "hook_event_name": "PostToolUse",
            "tool_name": "Task",
            "tool_use_id": "task-A",
            "tool_response": "search results",
        },
    )
    await _post_hook(
        agent,
        {
            "session_id": session_id,
            "hook_event_name": "PostToolUse",
            "tool_name": "Task",
            "tool_use_id": "task-B",
            "tool_response": "docs content",
        },
    )

    await _post_hook(agent, {"session_id": session_id, "hook_event_name": "Stop"})

    resp = await agent.get("/claude/hooks/spans")
    body = await resp.json()
    spans = body["spans"]

    # Filter to just this session's spans
    session_spans = [s for s in spans if s.get("session_id") == session_id]

    root_spans = [s for s in session_spans if s["parent_id"] == "undefined"]
    assert len(root_spans) == 1
    root = root_spans[0]

    agent_spans = [s for s in session_spans if s["meta"]["span"]["kind"] == "agent" and s["parent_id"] != "undefined"]
    assert len(agent_spans) == 2, f"Expected 2 subagent spans, got {len(agent_spans)}"

    # Both subagents should be parented to root — not to each other
    for agent_span in agent_spans:
        assert agent_span["parent_id"] == root["span_id"], (
            f"Subagent {agent_span['name']} has parent_id={agent_span['parent_id']} "
            f"but expected root span_id={root['span_id']}"
        )


def test_instrumented_live_task_subagent_parents_to_spawning_step():
    link_tracker = ClaudeLinkTracker()
    hooks = ClaudeHooksAPI(link_tracker=link_tracker)
    proxy = ClaudeProxyAPI(hooks_api=hooks, link_tracker=link_tracker)
    session_id = "sess-live-step-subagent"

    hooks._dispatch_hook({"session_id": session_id, "hook_event_name": "SessionStart", "lapdog_instrumented": True})
    hooks._dispatch_hook({"session_id": session_id, "hook_event_name": "UserPromptSubmit", "user_prompt": "Run a task"})
    session = hooks._sessions[session_id]
    llm_span = proxy._create_llm_span(
        session,
        {"model": "claude-opus-4-7", "messages": [{"role": "user", "content": "Run a task"}]},
        {
            "model": "claude-opus-4-7",
            "usage": {"input_tokens": 10, "output_tokens": 5},
            "content": [
                {"type": "text", "text": "Launching an Explore subagent."},
                {
                    "type": "tool_use",
                    "id": "task-1",
                    "name": "Task",
                    "input": {"description": "Explore", "prompt": "go look"},
                },
            ],
        },
        start_ns=1_000,
        duration_ns=500,
    )
    hooks._assembled_spans.append(llm_span)

    hooks._dispatch_hook(
        {
            "session_id": session_id,
            "hook_event_name": "PreToolUse",
            "tool_name": "Task",
            "tool_use_id": "task-1",
            "tool_input": {"description": "Explore", "prompt": "go look"},
        }
    )
    hooks._dispatch_hook({"session_id": session_id, "hook_event_name": "SubagentStart", "agent_type": "Task"})

    spans = [s for s in hooks._assembled_spans if s.get("session_id") == session_id]
    by_id = {s["span_id"]: s for s in spans}
    step = next(s for s in spans if s["meta"]["span"]["kind"] == "step")
    subagent = next(s for s in spans if s["meta"]["span"]["kind"] == "agent" and s["parent_id"] != "undefined")

    assert llm_span["parent_id"] == step["span_id"]
    assert subagent["name"] == "Task - Explore"
    assert subagent["parent_id"] == step["span_id"]
    assert by_id[subagent["parent_id"]]["meta"]["span"]["kind"] == "step"
