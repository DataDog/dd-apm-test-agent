"""Lapdog server composed on top of the Datadog APM test-agent application."""

import gzip
from typing import Any
from typing import Awaitable
from typing import Callable
from typing import List
from typing import Optional

from aiohttp import web
import msgpack

from ddapm_test_agent import agent as test_agent
from ddapm_test_agent.cors import with_cors

from .claude_hooks import ClaudeHooksAPI
from .claude_link_tracker import ClaudeLinkTracker
from .claude_proxy import ClaudeProxyAPI
from .codex_hooks import CodexHooksAPI
from .codex_proxy import CodexProxyAPI
from .federated_search import FederatedSearch
from .forwarding import Forwarding
from .forwarding import load_forwarding_config
from .llmobs_event_platform import LLMObsEventPlatformAPI
from .otel.intake import OTLPIntake
from .pi_hooks import PiHooksAPI
from .span_store import max_memory_from_env
from .span_store import request_budget


def _inject_lapdog_forwarded(data: bytes, content_encoding: str) -> bytes:
    """Add ``lapdog_forwarded:true`` to each forwarded LLMObs span."""
    try:
        is_gzipped = "gzip" in content_encoding.lower()
        if is_gzipped:
            data = gzip.decompress(data)
        payload = msgpack.unpackb(data, raw=False)
        if isinstance(payload, dict):
            ml_obs = payload.get("ml_obs")
            spans = (ml_obs.get("spans") if isinstance(ml_obs, dict) else None) or payload.get("spans") or []
            for span in spans:
                if not isinstance(span, dict):
                    continue
                tags = span.get("tags") or []
                if "lapdog_forwarded:true" not in tags:
                    span["tags"] = tags + ["lapdog_forwarded:true"]
        data = msgpack.packb(payload, use_bin_type=True)
        if is_gzipped:
            data = gzip.compress(data)
    except Exception:
        pass
    return data


def extend_app(app: web.Application) -> web.Application:
    """Add Lapdog routes, shared state, forwarding behavior, and cleanup hooks."""
    agent = app["agent"]
    # Lapdog handles incoming requests locally; LLMObs handlers forward separately.
    app["proxy_to_agent"] = False

    llmobs_event_platform_api = LLMObsEventPlatformAPI(agent)
    claude_link_tracker = ClaudeLinkTracker()
    max_memory_bytes = max_memory_from_env()
    agent.max_request_bytes = request_budget(max_memory_bytes)
    agent.request_eviction_listener = llmobs_event_platform_api.forget_requests
    claude_hooks_api = ClaudeHooksAPI(link_tracker=claude_link_tracker, max_memory_bytes=max_memory_bytes)
    claude_hooks_api.set_app(app)
    llmobs_event_platform_api.set_claude_hooks_api(claude_hooks_api)

    claude_proxy_api = ClaudeProxyAPI(hooks_api=claude_hooks_api, link_tracker=claude_link_tracker)
    pi_hooks_api = PiHooksAPI(hooks_api=claude_hooks_api)
    codex_hooks_api = CodexHooksAPI(hooks_api=claude_hooks_api)
    codex_proxy_api = CodexProxyAPI(hooks_api=codex_hooks_api)

    app.add_routes(claude_hooks_api.get_routes())
    app.add_routes(claude_proxy_api.get_routes())
    app.add_routes(pi_hooks_api.get_routes())
    app.add_routes(codex_hooks_api.get_routes())
    app.add_routes(codex_proxy_api.get_routes())

    app["llmobs_event_platform_api"] = llmobs_event_platform_api
    agent.llmobs_payload_transform = _inject_lapdog_forwarded
    agent.llmobs_span_update_listener = llmobs_event_platform_api.update_spans

    # Traces stay in memory here, and can also go to a Self-hosted lapdog server.
    forwarding = Forwarding(load_forwarding_config())
    forwarding.local_keys = lambda: (
        (str(span.get("trace_id", "")), str(span.get("span_id", "")))
        for span in llmobs_event_platform_api._memory.get_llmobs_spans()
    )
    agent.llmobs_payload_listener = forwarding.on_llmobs_payload
    otlp_intake = OTLPIntake(llmobs_event_platform_api._memory, forwarding)
    agent.otlp_trace_listener = otlp_intake.ingest
    app["lapdog_otlp_intake"] = otlp_intake

    async def reset_otlp_session(
        request: web.Request, handler: Callable[[web.Request], Awaitable[web.StreamResponse]]
    ) -> web.StreamResponse:
        clearing = request.match_info.handler == agent.handle_session_clear
        previous_requests = list(agent._requests) if clearing else []
        response = await handler(request)
        if request.match_info.handler == agent.handle_session_start and response.status < 300:
            otlp_intake.reset_session(request.get("session_token"))
            otlp_intake.reset_session(None)
        if clearing and response.status < 300:
            retained = {id(req) for req in agent._requests}
            llmobs_event_platform_api.forget_requests([req for req in previous_requests if id(req) not in retained])
            token = request.get("session_token")
            if token is None:
                otlp_intake.converter.clear()
            else:
                otlp_intake.reset_session(token)
                otlp_intake.reset_session(None)
        return response

    app.middlewares.append(web.middleware(reset_otlp_session))
    agent.otlp_http_middlewares.append(web.middleware(reset_otlp_session))
    claude_hooks_api.forwarding = forwarding
    app["lapdog_forwarding"] = forwarding
    app["info_extra"] = forwarding.info
    app.add_routes([web.route("*", "/lapdog/forwarding", with_cors(forwarding.handle_forwarding))])
    app.on_startup.append(forwarding.start)
    app.on_cleanup.append(forwarding.stop)
    # Searches read memory and, while Self-hosted forwarding is on, the Self-hosted server too.
    app.add_routes(FederatedSearch(llmobs_event_platform_api, forwarding).get_routes())

    async def cleanup_proxies(cleanup_app: web.Application) -> None:
        otlp_intake.converter.clear()
        await claude_proxy_api.close()
        await codex_proxy_api.close()

    app.on_cleanup.append(cleanup_proxies)
    return app


def make_app(*args: Any, **kwargs: Any) -> web.Application:
    """Create the standard test-agent app and extend it with Lapdog behavior."""
    return extend_app(test_agent.make_app(*args, **kwargs))


def main(args: Optional[List[str]] = None) -> None:
    """Run the Lapdog server using the shared test-agent server lifecycle."""
    test_agent.main(args=args, app_factory=make_app)


if __name__ == "__main__":
    main()
