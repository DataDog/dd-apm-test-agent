import json
import os
import platform
import signal
import subprocess
import time
import urllib.error
import urllib.request

import aiohttp
from aiohttp import web
import msgpack
import pytest

from ddapm_test_agent.trace import V1AnyValueKeys
from ddapm_test_agent.trace import decode_v1
from ddapm_test_agent.trace import trace_id


_FAST_EXIT_ARGS = ["--port=4318", "--otlp-http-port=4318"]


def test_log_level_info_includes_info_messages():
    """Regression test: --log-level=INFO should not be overridden to suppress INFO logs."""
    p = subprocess.run(
        ["ddapm-test-agent", "--log-level=INFO"] + _FAST_EXIT_ARGS,
        capture_output=True,
        text=True,
        timeout=5,
    )
    assert "INFO:" in p.stderr


def test_log_level_warning_excludes_info_messages():
    p = subprocess.run(
        ["ddapm-test-agent", "--log-level=WARNING"] + _FAST_EXIT_ARGS,
        capture_output=True,
        text=True,
        timeout=5,
    )
    assert "INFO:" not in p.stderr


def test_log_level_default_is_info():
    p = subprocess.run(
        ["ddapm-test-agent"] + _FAST_EXIT_ARGS,
        capture_output=True,
        text=True,
        timeout=5,
    )
    assert "INFO:" in p.stderr


def test_no_tcp_keepalive_oserror_on_loopback(available_port, otlp_http_port, otlp_grpc_port):
    env = os.environ.copy()
    env["PORT"] = available_port
    env["OTLP_HTTP_PORT"] = otlp_http_port
    env["OTLP_GRPC_PORT"] = otlp_grpc_port

    p = subprocess.Popen(
        ["ddapm-test-agent"],
        env=env,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        url = f"http://127.0.0.1:{available_port}/info"
        connected = False
        for _ in range(100):
            try:
                urllib.request.urlopen(url, timeout=1)
                connected = True
                break
            except (urllib.error.URLError, OSError):
                time.sleep(0.05)
    finally:
        p.terminate()
        _, stderr = p.communicate(timeout=5)

    assert connected, "Agent did not start in time"
    assert "OSError: [Errno 22] Invalid argument" not in stderr


# Windows-only import for named pipes
if platform.system() == "Windows":
    try:
        import win32pipe
    except ImportError:
        win32pipe = None


async def test_trace(
    agent,
    v04_reference_http_trace_payload_headers,
    v04_reference_http_trace_payload_data,
    v04_reference_http_trace_payload_data_raw,
):
    resp = await agent.put(
        "/v0.4/traces",
        headers=v04_reference_http_trace_payload_headers,
        data=v04_reference_http_trace_payload_data,
    )
    assert resp.status == 200, await resp.text()

    tid = trace_id(v04_reference_http_trace_payload_data_raw[0])
    resp = await agent.get("/test/traces", params={"trace_ids": str(tid)})
    assert resp.status == 200
    assert json.loads(await resp.text()) == v04_reference_http_trace_payload_data_raw
    resp = await agent.get("/test/traces")
    assert resp.status == 200
    assert json.loads(await resp.text()) == v04_reference_http_trace_payload_data_raw

    resp = await agent.get("/test/session/clear")
    assert resp.status == 200

    resp = await agent.get("/test/traces", params={"trace_ids": "123456"})
    assert resp.status == 200
    assert await resp.text() == "[[]]"


async def test_trace_clear_token(
    agent,
    v04_reference_http_trace_payload_headers,
    v04_reference_http_trace_payload_data,
):
    resp = await agent.put(
        "/v0.4/traces",
        params={"test_session_token": "1"},
        headers=v04_reference_http_trace_payload_headers,
        data=v04_reference_http_trace_payload_data,
    )
    assert resp.status == 200, await resp.text()

    resp = await agent.get("/test/session/clear", params={"test_session_token": "1"})
    assert resp.status == 200

    resp = await agent.get("/test/traces", params={"trace_ids": "123456"})
    assert resp.status == 200
    assert await resp.text() == "[[]]"


async def test_trace_agent_sample_rate(
    agent,
    v04_reference_http_trace_payload_headers,
    v04_reference_http_trace_payload_data,
):
    agent_rates = {"service:test,env:staging": 0.5}
    resp = await agent.get(
        "/test/session/start",
        params={"test_session_token": "1", "agent_sample_rate_by_service": json.dumps(agent_rates)},
    )
    assert resp.status == 200, await resp.text()
    resp = await agent.put(
        "/v0.4/traces",
        params={"test_session_token": "1"},
        headers=v04_reference_http_trace_payload_headers,
        data=v04_reference_http_trace_payload_data,
    )
    assert resp.status == 200, await resp.text()
    assert await resp.json() == {"rate_by_service": {"service:test,env:staging": 0.5}}


async def test_info(agent):
    resp = await agent.get("/info")
    assert resp.status == 200
    assert await resp.json() == {
        "version": "test",
        "endpoints": [
            "/v0.4/traces",
            "/v0.5/traces",
            "/v0.7/traces",
            "/v1.0/traces",
            "/v0.6/stats",
            "/telemetry/proxy/",
            "/v0.7/config",
            "/tracer_flare/v1",
            "/evp_proxy/v2/",
            "/evp_proxy/v4/",
        ],
        "peer_tags": [
            "db.name",
            "mongodb.db",
            "messaging.system",
        ],
        "feature_flags": [],
        "config": {},
        "client_drop_p0s": True,
        "span_events": True,
        "llmobs_data_forwarding": False,
        "authenticated": False,
    }


async def test_info_custom_version(agent, monkeypatch):
    custom_version = "1.2.3"
    monkeypatch.setenv("TEST_AGENT_VERSION", custom_version)

    resp = await agent.get("/info")
    assert resp.status == 200

    info = await resp.json()
    assert info["version"] == custom_version

    # Verify other fields are still present
    assert "endpoints" in info
    assert "peer_tags" in info


async def test_apmtelemetry(
    agent,
    v2_reference_http_apmtelemetry_payload_headers,
    v2_reference_http_apmtelemetry_payload_data_raw,
    v2_reference_http_apmtelemetry_payload_data,
):
    resp = await agent.post(
        "/telemetry/proxy/api/v2/apmtelemetry",
        headers=v2_reference_http_apmtelemetry_payload_headers,
        data=v2_reference_http_apmtelemetry_payload_data,
    )
    assert resp.status == 200, await resp.text()

    rid = v2_reference_http_apmtelemetry_payload_data_raw["runtime_id"]
    resp = await agent.get("/test/apmtelemetry", params={"runtime_ids": rid})
    assert resp.status == 200
    assert json.loads(await resp.text()) == [v2_reference_http_apmtelemetry_payload_data_raw]

    resp = await agent.get("/test/apmtelemetry")
    assert resp.status == 200
    assert json.loads(await resp.text()) == [v2_reference_http_apmtelemetry_payload_data_raw]

    resp = await agent.get("/test/session/clear")
    assert resp.status == 200

    resp = await agent.get(
        "/test/apmtelemetry",
        params={"runtime_ids": "e81ece6d-7813-47f2-8337-d342f69626bb"},
    )
    assert resp.status == 200
    assert await resp.text() == "[]"


async def test_get_trace_check_summary_full_results_and_clear(
    agent, v04_reference_http_trace_payload_data, v04_reference_http_trace_payload_headers
):
    expected_output = {
        "trace_stall": {"Passed_Checks": 3, "Failed_Checks": 0, "Skipped_Checks": 0},
        "meta_tracer_version_header": {"Passed_Checks": 3, "Failed_Checks": 0, "Skipped_Checks": 0},
        "trace_content_length": {"Passed_Checks": 3, "Failed_Checks": 0, "Skipped_Checks": 0},
        "trace_count_header": {"Passed_Checks": 3, "Failed_Checks": 0, "Skipped_Checks": 0},
    }
    await agent.put(
        "/v0.4/traces",
        headers=v04_reference_http_trace_payload_headers,
        data=v04_reference_http_trace_payload_data,
    )
    v04_reference_http_trace_payload_headers["X-Datadog-Test-Session-Token"] = "other"
    await agent.put(
        "/v0.4/traces",
        headers=v04_reference_http_trace_payload_headers,
        data=v04_reference_http_trace_payload_data,
    )
    await agent.put(
        "/v0.4/traces",
        headers=v04_reference_http_trace_payload_headers,
        data=v04_reference_http_trace_payload_data,
    )

    response = await agent.get("/test/trace_check/summary?return_all=true")
    assert response.status == 200
    assert await response.json() == expected_output


async def test_get_trace_check_summary_partial_results(
    agent, v04_reference_http_trace_payload_data, v04_reference_http_trace_payload_headers
):
    expected_output = {
        "trace_stall": {"Passed_Checks": 1, "Failed_Checks": 0, "Skipped_Checks": 0},
        "meta_tracer_version_header": {"Passed_Checks": 1, "Failed_Checks": 0, "Skipped_Checks": 0},
        "trace_content_length": {"Passed_Checks": 1, "Failed_Checks": 0, "Skipped_Checks": 0},
        "trace_count_header": {"Passed_Checks": 1, "Failed_Checks": 0, "Skipped_Checks": 0},
    }
    await agent.put(
        "/v0.4/traces",
        headers=v04_reference_http_trace_payload_headers,
        data=v04_reference_http_trace_payload_data,
    )
    v04_reference_http_trace_payload_headers["X-Datadog-Test-Session-Token"] = "token123"
    await agent.put(
        "/v0.4/traces",
        headers=v04_reference_http_trace_payload_headers,
        data=v04_reference_http_trace_payload_data,
    )
    response = await agent.get("/test/trace_check/summary", headers={"X-Datadog-Test-Session-Token": "token123"})
    assert response.status == 200
    assert await response.json() == expected_output


async def test_get_trace_check_summary_no_results(
    agent, v04_reference_http_trace_payload_data, v04_reference_http_trace_payload_headers
):
    expected_output = {}
    await agent.put(
        "/v0.4/traces",
        headers=v04_reference_http_trace_payload_headers,
        data=v04_reference_http_trace_payload_data,
    )
    response = await agent.get(
        "/test/trace_check/summary?return_all=false", headers={"X-Datadog-Test-Session-Token": "token123"}
    )
    assert response.status == 200
    assert await response.json() == expected_output


async def test_get_trace_check_results_and_clear(
    agent, v04_reference_http_trace_payload_data, v04_reference_http_trace_payload_headers
):
    expected_output = {
        "trace_stall": {"Passed_Checks": 4, "Failed_Checks": 0, "Skipped_Checks": 0},
        "meta_tracer_version_header": {"Passed_Checks": 4, "Failed_Checks": 0, "Skipped_Checks": 0},
        "trace_content_length": {"Passed_Checks": 4, "Failed_Checks": 0, "Skipped_Checks": 0},
        "trace_count_header": {"Passed_Checks": 0, "Failed_Checks": 4, "Skipped_Checks": 0},
    }
    v04_reference_http_trace_payload_headers["X-Datadog-Trace-Count"] = "2"
    await agent.put(
        "/v0.4/traces",
        headers=v04_reference_http_trace_payload_headers,
        data=v04_reference_http_trace_payload_data,
    )
    v04_reference_http_trace_payload_headers["X-Datadog-Test-Session-Token"] = "other"
    await agent.put(
        "/v0.4/traces",
        headers=v04_reference_http_trace_payload_headers,
        data=v04_reference_http_trace_payload_data,
    )
    await agent.put(
        "/v0.4/traces",
        headers=v04_reference_http_trace_payload_headers,
        data=v04_reference_http_trace_payload_data,
    )
    v04_reference_http_trace_payload_headers["X-Datadog-Test-Session-Token"] = "other2"
    await agent.put(
        "/v0.4/traces",
        headers=v04_reference_http_trace_payload_headers,
        data=v04_reference_http_trace_payload_data,
    )

    response = await agent.get("/test/trace_check/summary?return_all=true")
    assert response.status == 200
    assert await response.json() == expected_output

    response = await agent.get("/test/trace_check/summary?return_all=true")
    assert response.status == 200
    assert await response.json() == expected_output

    response = await agent.get("/test/trace_check/clear?test_session_token=other")
    assert response.status == 200

    response = await agent.get("/test/trace_check/summary?return_all=true")
    assert response.status == 200
    response_json = await response.json()
    assert response_json["trace_count_header"]["Failed_Checks"] == 2

    response = await agent.get("/test/trace_check/clear?clear_all=true")
    assert response.status == 200

    response = await agent.get("/test/trace_check/summary?return_all=true")
    assert response.status == 200
    response_json = await response.json()
    assert response_json == {}


async def test_get_trace_failures_and_clear_json(
    agent, v04_reference_http_trace_payload_data, v04_reference_http_trace_payload_headers
):
    results = {
        "trace_count_header": [
            "At request <Request PUT /v0.4/traces >:\n   At headers:\n    - {'Accept': '*/*',\n     'Accept-Encoding': 'gzip, deflate',\n     'Content-Length': '371',\n     'Content-Type': 'application/msgpack',\n     'Datadog-Meta-Tracer-Version': 'v0.1',\n     'Host': '127.0.0.1:.*',\n     'User-Agent': 'Python/3.11 aiohttp/3.8.4',\n     'X-Datadog-Trace-Count': '2'}\n    At payload (1 traces):\n    ❌ Check 'trace_count_header' failed: X-Datadog-Trace-Count value (2) does not match actual number of traces (1)\n",
            "At request <Request PUT /v0.4/traces >:\n   At headers:\n    - {'Accept': '*/*',\n     'Accept-Encoding': 'gzip, deflate',\n     'Content-Length': '371',\n     'Content-Type': 'application/msgpack',\n     'Datadog-Meta-Tracer-Version': 'v0.1',\n     'Host': '127.0.0.1:.*',\n     'User-Agent': 'Python/3.11 aiohttp/3.8.4',\n     'X-Datadog-Test-Session-Token': 'other',\n     'X-Datadog-Trace-Count': '2'}\n    At payload (1 traces):\n    ❌ Check 'trace_count_header' failed: X-Datadog-Trace-Count value (2) does not match actual number of traces (1)\n",
            "At request <Request PUT /v0.4/traces >:\n   At headers:\n    - {'Accept': '*/*',\n     'Accept-Encoding': 'gzip, deflate',\n     'Content-Length': '371',\n     'Content-Type': 'application/msgpack',\n     'Datadog-Meta-Tracer-Version': 'v0.1',\n     'Host': '127.0.0.1:.*',\n     'User-Agent': 'Python/3.11 aiohttp/3.8.4',\n     'X-Datadog-Test-Session-Token': 'other',\n     'X-Datadog-Trace-Count': '2'}\n    At payload (1 traces):\n    ❌ Check 'trace_count_header' failed: X-Datadog-Trace-Count value (2) does not match actual number of traces (1)\n",
            "At request <Request PUT /v0.4/traces >:\n   At headers:\n    - {'Accept': '*/*',\n     'Accept-Encoding': 'gzip, deflate',\n     'Content-Length': '371',\n     'Content-Type': 'application/msgpack',\n     'Datadog-Meta-Tracer-Version': 'v0.1',\n     'Host': '127.0.0.1:.*',\n     'User-Agent': 'Python/3.11 aiohttp/3.8.4',\n     'X-Datadog-Test-Session-Token': 'other2',\n     'X-Datadog-Trace-Count': '2'}\n    At payload (1 traces):\n    ❌ Check 'trace_count_header' failed: X-Datadog-Trace-Count value (2) does not match actual number of traces (1)\n",
        ]
    }
    await agent.put(
        "/v0.4/traces",
        headers=v04_reference_http_trace_payload_headers,
        data=v04_reference_http_trace_payload_data,
    )
    v04_reference_http_trace_payload_headers["X-Datadog-Trace-Count"] = "2"
    await agent.put(
        "/v0.4/traces",
        headers=v04_reference_http_trace_payload_headers,
        data=v04_reference_http_trace_payload_data,
    )
    v04_reference_http_trace_payload_headers["X-Datadog-Test-Session-Token"] = "other"
    await agent.put(
        "/v0.4/traces",
        headers=v04_reference_http_trace_payload_headers,
        data=v04_reference_http_trace_payload_data,
    )
    await agent.put(
        "/v0.4/traces",
        headers=v04_reference_http_trace_payload_headers,
        data=v04_reference_http_trace_payload_data,
    )
    v04_reference_http_trace_payload_headers["X-Datadog-Test-Session-Token"] = "other2"
    await agent.put(
        "/v0.4/traces",
        headers=v04_reference_http_trace_payload_headers,
        data=v04_reference_http_trace_payload_data,
    )

    response = await agent.get("/test/trace_check/failures?return_all=true&use_json=true")
    assert response.status == 400
    resp = await response.json()
    assert resp.keys() == results.keys()
    assert len(resp["trace_count_header"]) == 4

    response = await agent.get("/test/trace_check/clear?test_session_token=other")
    assert response.status == 200

    response = await agent.get("/test/trace_check/failures?return_all=true&use_json=true")
    assert response.status == 400
    resp = await response.json()
    assert resp.keys() == results.keys()
    assert len(resp["trace_count_header"]) == 2

    response = await agent.get("/test/trace_check/clear?clear_all=true")
    assert response.status == 200

    response = await agent.get("/test/trace_check/summary?return_all=true&use_json=true")
    assert response.status == 200
    assert await response.json() == {}


async def test_integrations_from_trace(
    agent, v04_reference_http_trace_payload_headers, v04_reference_http_trace_payload_data
):
    resp = await agent.put(
        "/v0.4/traces",
        headers=v04_reference_http_trace_payload_headers,
        data=v04_reference_http_trace_payload_data,
    )
    assert resp.status == 200, await resp.text()

    resp = await agent.get("/test/integrations/tested_versions")
    assert resp.status == 200

    text = await resp.text()

    assert (
        text
        == "language_name,tracer_version,integration_name,integration_version,dependency_name\npython,v0.1,express,1.2.3,express\n"
    )


async def test_put_integrations(
    agent,
):
    resp = await agent.put(
        "/test/session/integrations",
        data=json.dumps(
            {
                "integration_name": "flask",
                "integration_version": "1.1.1",
                "dependency_name": "not_flask",
                "tracer_version": "v1",
                "tracer_language": "python",
            }
        ),
    )
    assert resp.status == 200, await resp.text()

    resp = await agent.get("/test/integrations/tested_versions")
    assert resp.status == 200

    text = await resp.text()

    assert (
        text
        == "language_name,tracer_version,integration_name,integration_version,dependency_name\npython,v1,flask,1.1.1,not_flask\n"
    )


@pytest.mark.skipif(platform.system() == "Windows", reason="Unix domain sockets are not supported on Windows")
async def test_uds(tmp_path, agent, available_port, otlp_http_port, otlp_grpc_port, loop):
    env = os.environ.copy()
    env["DD_APM_RECEIVER_SOCKET"] = str(tmp_path / "apm.socket")
    env["PORT"] = str(available_port)
    env["OTLP_HTTP_PORT"] = otlp_http_port
    env["OTLP_GRPC_PORT"] = otlp_grpc_port
    p = subprocess.Popen(["ddapm-test-agent"], env=env)

    # Poll for the socket: startup can take well over a second on loaded CI runners.
    deadline = time.monotonic() + 15
    while not (tmp_path / "apm.socket").exists() and time.monotonic() < deadline:
        assert p.poll() is None, "Test agent exited with code %s before creating the socket" % p.returncode
        time.sleep(0.05)
    assert (tmp_path / "apm.socket").exists(), "Test agent did not create the socket in time"

    # Check the permissions
    assert (tmp_path / "apm.socket").stat().st_mode & 0o722 == 0o722

    # Check that the test agent is running
    await agent.put("/v0.4/traces", data=b"")
    resp = await agent.get("/test/session/requests")
    assert resp.status == 200, await resp.text()

    # Kill the process without atexit handlers
    os.kill(p.pid, signal.SIGKILL)

    # Ensure the test agent can start again
    try:
        subprocess.run(["ddapm-test-agent"], env=env, timeout=0.1)
    except subprocess.TimeoutExpired:
        # Expected since the test agent should start up normally
        pass
    else:
        raise Exception("Test agent failed to start")


@pytest.mark.skipif(platform.system() != "Windows", reason="Named pipes are Windows-specific")
def test_named_pipe(available_port, otlp_http_port, otlp_grpc_port):

    # Windows named pipe path
    pipe_path = "\\\\.\\pipe\\dd-apm-test-agent"

    env = os.environ.copy()
    env["DD_APM_RECEIVER_NAMED_PIPE"] = pipe_path
    env["PORT"] = str(available_port)
    env["OTLP_HTTP_PORT"] = otlp_http_port
    env["OTLP_GRPC_PORT"] = otlp_grpc_port

    p = subprocess.Popen(["ddapm-test-agent"], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    try:
        # Wait a bit for startup
        time.sleep(2)

        # Check if process is still running (didn't crash on startup)
        if p.poll() is not None:
            stdout, stderr = p.communicate()
            raise AssertionError(f"Agent failed to start with named pipe. stderr: {stderr}, stdout: {stdout}")

        # Test named pipe functionality by sending a request
        try:
            # Give agent a moment to fully initialize named pipe server
            time.sleep(1)

            # Create a simple HTTP request to send via named pipe
            # This tests actual functionality rather than just pipe existence
            http_request = (
                "POST /v0.4/traces HTTP/1.1\r\n"
                "Host: localhost\r\n"
                "Content-Type: application/msgpack\r\n"
                "Content-Length: 1\r\n"
                "\r\n"
                "\x90"  # Empty msgpack array
            ).encode()

            # Connect to named pipe and send request
            with open(pipe_path, "wb") as pipe:
                pipe.write(http_request)
                pipe.flush()

            print(f"Successfully sent request through named pipe: {pipe_path}")

        except Exception as e:
            raise AssertionError(f"Named pipe functionality test failed: {e}. Agent stderr: {stderr} stdout: {stdout}")

    finally:
        # Clean up: kill the process
        try:
            p.terminate()
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()


async def test_post_known_settings(agent):
    resp = await agent.post(
        "/test/settings",
        data='{ "trace_request_delay": 5 }',
    )

    assert resp.status == 202, await resp.text()
    assert agent.app["trace_request_delay"] == 5

    resp = await agent.post(
        "/test/settings",
        data='{ "trace_request_delay": 0 }',
    )

    assert resp.status == 202, await resp.text()
    assert agent.app["trace_request_delay"] == 0


async def test_post_unknown_settings(
    agent,
):
    resp = await agent.post(
        "/test/settings",
        data='{ "dummy_setting": 5 }',
    )

    assert resp.status == 422
    text = await resp.text()
    assert text == "Unknown key: 'dummy_setting'"
    assert "dummy_setting" not in agent.app


@pytest.mark.parametrize("dd_api_key_validation_response", [(200, {"valid": True})])
async def test_info_authenticated_with_valid_api_key(agent, dd_api_key_validation_requests):
    resp = await agent.get("/info")
    assert resp.status == 200
    assert (await resp.json())["authenticated"] is True
    assert dd_api_key_validation_requests == [
        {"url": "https://api.datadoghq.com/api/v1/validate", "headers": {"DD-API-KEY": "1234567890"}}
    ]


@pytest.mark.parametrize("agent_url", ["http://127.0.0.1:9876"])
@pytest.mark.parametrize("dd_api_key_validation_response", [(200, {"valid": True})])
@pytest.mark.parametrize("dd_api_key", [""])
@pytest.mark.parametrize("disable_llmobs_data_forwarding", [False])
async def test_agent_url_authorizes_llmobs_forwarding_without_a_key(agent, dd_api_key_validation_requests):
    assert agent.app["authenticated"] is True
    assert agent.app["disable_llmobs_data_forwarding"] is False
    # The agent holds the key; validate through its EVP proxy.
    assert dd_api_key_validation_requests == [
        {
            "url": "http://127.0.0.1:9876/evp_proxy/v2/api/v1/validate",
            "headers": {"X-Datadog-EVP-Subdomain": "api"},
            "timeout": 5,
        }
    ]


async def test_post_settings_rejects_invalid_api_key(agent):
    resp = await agent.post("/test/settings", data='{ "dd_api_key": "bad-key" }')
    assert resp.status == 422
    assert agent.app["dd_api_key"] == "1234567890"
    assert agent.app["authenticated"] is False


@pytest.mark.parametrize("dd_api_key_validation_response", [(200, {"valid": True})])
async def test_post_settings_accepts_valid_api_key(agent, dd_api_key_validation_requests):
    resp = await agent.post("/test/settings", data='{ "dd_api_key": "good-key", "dd_site": "datadoghq.eu" }')
    assert resp.status == 202, await resp.text()
    assert agent.app["dd_api_key"] == "good-key"
    assert agent.app["dd_site"] == "datadoghq.eu"
    assert agent.app["authenticated"] is True
    assert dd_api_key_validation_requests[-1] == {
        "url": "https://api.datadoghq.eu/api/v1/validate",
        "headers": {"DD-API-KEY": "good-key"},
    }


async def test_evp_proxy_v4_api_v2_errorsintake(agent):
    resp = await agent.post("/evp_proxy/v4/api/v2/errorsintake", data='{"key": "value"}')
    assert resp.status == 200, await resp.text()

    resp = await agent.get("/test/session/requests")
    assert resp.status == 200
    reqs = await resp.json()
    assert len(reqs) == 1


async def test_evp_proxy_v2_api_v2_llmobs(agent):
    resp = await agent.post("/evp_proxy/v2/api/v2/llmobs", data='{"key": "value"}')
    assert resp.status == 200, await resp.text()

    resp = await agent.get("/test/session/requests")
    assert resp.status == 200
    reqs = await resp.json()
    assert len(reqs) == 1


async def test_evp_proxy_v4_api_v2_llmobs(agent):
    resp = await agent.post("/evp_proxy/v4/api/v2/llmobs", data='{"key": "value"}')
    assert resp.status == 200, await resp.text()

    resp = await agent.get("/test/session/requests")
    assert resp.status == 200
    reqs = await resp.json()
    assert len(reqs) == 1


async def test_evp_proxy_v2_api_intake_llmobs_v1_eval_metric(agent):
    resp = await agent.post("/evp_proxy/v2/api/intake/llm-obs/v1/eval-metric", data='{"key": "value"}')
    assert resp.status == 200, await resp.text()

    resp = await agent.get("/test/session/requests")
    assert resp.status == 200
    reqs = await resp.json()
    assert len(reqs) == 1


async def test_evp_proxy_v2_api_intake_llmobs_v2_eval_metric(agent):
    resp = await agent.post("/evp_proxy/v2/api/intake/llm-obs/v2/eval-metric", data='{"key": "value"}')
    assert resp.status == 200, await resp.text()

    resp = await agent.get("/test/session/requests")
    assert resp.status == 200
    reqs = await resp.json()
    assert len(reqs) == 1


async def test_evp_proxy_v2_api_v2_exposures(agent):
    resp = await agent.post("/evp_proxy/v2/api/v2/exposures", data='{"key": "value"}')
    assert resp.status == 200, await resp.text()

    resp = await agent.get("/test/session/requests")
    assert resp.status == 200
    reqs = await resp.json()
    assert len(reqs) == 1


_LLMOBS_META_STRUCT_PAYLOAD = {
    "trace_id": "11111111111111111111111111111111",
    "parent_id": "00000000000000000000000000000001",
    "name": "openai.chat.completion",
    "meta": {
        "span": {"kind": "llm"},
        "input": {"value": "hi"},
        "output": {"value": "hello"},
        "model_name": "gpt-4",
        "model_provider": "openai",
    },
    "metrics": {"input_tokens": 5, "output_tokens": 7, "total_tokens": 12},
    "tags": {"env": "test", "service": "weblog"},
}


def _v04_trace_with_llmobs(llmobs_payload, span_id=1234, trace_id=4321):
    return msgpack.packb(
        [
            [
                {
                    "name": "openai.request",
                    "service": "weblog",
                    "resource": "openai.chat.completion",
                    "span_id": span_id,
                    "trace_id": trace_id,
                    "start": 1_700_000_000_000_000_000,
                    "duration": 250_000_000,
                    "error": 0,
                    "meta": {},
                    "meta_struct": {"_llmobs": msgpack.packb(llmobs_payload)},
                }
            ]
        ]
    )


async def test_session_requests_synthesizes_llmobs_from_v04_meta_struct(
    agent, v04_reference_http_trace_payload_headers
):
    import base64

    resp = await agent.put(
        "/v0.4/traces",
        headers=v04_reference_http_trace_payload_headers,
        data=_v04_trace_with_llmobs(_LLMOBS_META_STRUCT_PAYLOAD),
    )
    assert resp.status == 200, await resp.text()

    resp = await agent.get("/test/session/requests")
    reqs = await resp.json()
    synthetic = [r for r in reqs if r["url"].endswith("/evp_proxy/v4/api/v2/llmobs")]
    assert len(synthetic) == 1, reqs

    # The synthesized body is a JSON array of event envelopes, mirroring a batched
    # LLMObsSpanWriter flush (one request, N events).
    events = json.loads(base64.b64decode(synthetic[0]["body"]))
    assert isinstance(events, list)
    assert len(events) == 1
    event = events[0]["spans"][0]
    assert event["span_id"] == "1234"
    assert event["trace_id"] == _LLMOBS_META_STRUCT_PAYLOAD["trace_id"]
    assert event["start_ns"] == 1_700_000_000_000_000_000
    assert event["status"] == "ok"
    assert event["meta"]["span"]["kind"] == "llm"


async def test_session_requests_synthesizes_llmobs_from_v1_meta_struct(agent, v04_reference_http_trace_payload_headers):
    import base64

    # A v1 ``_llmobs`` bytes attribute synthesizes the same EVP llmobs request as a v0.4 meta_struct span.
    span = {
        1: "weblog",
        2: "openai.request",
        3: "res",
        4: 1234,
        5: 0,
        6: 1_700_000_000_000_000_000,
        7: 250_000_000,
        8: False,
        9: ["_llmobs", V1AnyValueKeys.BYTES, msgpack.packb(_LLMOBS_META_STRUCT_PAYLOAD)],
    }
    chunk = {1: 1, 3: [], 4: [span], 6: bytes(16)}
    resp = await agent.put(
        "/v1.0/traces",
        headers=v04_reference_http_trace_payload_headers,
        data=msgpack.packb({11: [chunk]}),
    )
    assert resp.status == 200, await resp.text()

    reqs = await (await agent.get("/test/session/requests")).json()
    synthetic = [r for r in reqs if r["url"].endswith("/evp_proxy/v4/api/v2/llmobs")]
    assert len(synthetic) == 1, reqs

    events = json.loads(base64.b64decode(synthetic[0]["body"]))
    assert len(events) == 1
    event = events[0]["spans"][0]
    assert event["span_id"] == "1234"
    assert event["trace_id"] == _LLMOBS_META_STRUCT_PAYLOAD["trace_id"]
    assert event["start_ns"] == 1_700_000_000_000_000_000
    assert event["meta"]["span"]["kind"] == "llm"


async def test_session_requests_batches_multiple_llmobs_spans_into_one_request(
    agent, v04_reference_http_trace_payload_headers
):
    import base64

    # Two LLMObs-bearing spans in a single v0.4 POST must be synthesized as ONE EVP
    # request carrying both events (matches prompt-caching: num=1 request, 2 spans).
    payload = msgpack.packb(
        [
            [
                {
                    "name": "openai.request",
                    "service": "weblog",
                    "span_id": 1111,
                    "trace_id": 4321,
                    "start": 1_700_000_000_000_000_000,
                    "duration": 1,
                    "error": 0,
                    "meta": {},
                    "meta_struct": {"_llmobs": msgpack.packb(_LLMOBS_META_STRUCT_PAYLOAD)},
                }
            ],
            [
                {
                    "name": "openai.request",
                    "service": "weblog",
                    "span_id": 2222,
                    "trace_id": 8765,
                    "start": 1_700_000_000_000_000_001,
                    "duration": 1,
                    "error": 0,
                    "meta": {},
                    "meta_struct": {"_llmobs": msgpack.packb(_LLMOBS_META_STRUCT_PAYLOAD)},
                }
            ],
        ]
    )
    headers = dict(v04_reference_http_trace_payload_headers)
    headers["X-Datadog-Trace-Count"] = "2"
    resp = await agent.put("/v0.4/traces", headers=headers, data=payload)
    assert resp.status == 200, await resp.text()

    reqs = await (await agent.get("/test/session/requests")).json()
    synthetic = [r for r in reqs if r["url"].endswith("/evp_proxy/v4/api/v2/llmobs")]
    assert len(synthetic) == 1, reqs
    events = json.loads(base64.b64decode(synthetic[0]["body"]))
    assert {e["spans"][0]["span_id"] for e in events} == {"1111", "2222"}


async def test_session_requests_no_synthesis_without_llmobs_meta_struct(
    agent, v04_reference_http_trace_payload_headers
):
    payload = msgpack.packb([[{"name": "web", "span_id": 1, "trace_id": 2, "start": 1, "duration": 1, "meta": {}}]])
    resp = await agent.put("/v0.4/traces", headers=v04_reference_http_trace_payload_headers, data=payload)
    assert resp.status == 200, await resp.text()

    reqs = await (await agent.get("/test/session/requests")).json()
    assert not any(r["url"].endswith("/evp_proxy/v4/api/v2/llmobs") for r in reqs)


async def test_session_requests_dedupes_real_evp_post_against_meta_struct(
    agent, v04_reference_http_trace_payload_headers
):
    # Predicted-drop fallback: SDK posts directly to EVP for the same span that
    # also rides via meta_struct. Synthesis must be suppressed to avoid duplicates.
    real_envelope = {
        "_dd.stage": "raw",
        "event_type": "span",
        "spans": [
            {
                "trace_id": _LLMOBS_META_STRUCT_PAYLOAD["trace_id"],
                "span_id": "1234",
                "start_ns": 1,
                "duration": 1,
                "status": "ok",
                "meta": {},
                "metrics": {},
                "tags": [],
                "_dd": {},
            }
        ],
    }
    resp = await agent.post(
        "/evp_proxy/v4/api/v2/llmobs",
        headers={"Content-Type": "application/msgpack"},
        data=msgpack.packb(real_envelope),
    )
    assert resp.status == 200, await resp.text()

    resp = await agent.put(
        "/v0.4/traces",
        headers=v04_reference_http_trace_payload_headers,
        data=_v04_trace_with_llmobs(_LLMOBS_META_STRUCT_PAYLOAD),
    )
    assert resp.status == 200, await resp.text()

    reqs = await (await agent.get("/test/session/requests")).json()
    llmobs_entries = [r for r in reqs if r["url"].endswith("/evp_proxy/v4/api/v2/llmobs")]
    assert len(llmobs_entries) == 1


async def test_trace_v1(
    agent,
    v04_reference_http_trace_payload_headers,
    v1_reference_http_trace_payload_data,
):
    resp = await agent.put(
        "/v1.0/traces",
        headers=v04_reference_http_trace_payload_headers,
        data=v1_reference_http_trace_payload_data,
    )
    assert resp.status == 200, await resp.text()

    result_resp = await agent.get("/test/traces", params={"trace_ids": str(8675)})

    assert result_resp.status == 200
    result = json.loads(await result_resp.text())
    assert len(result) == 1
    assert len(result[0]) == 1, result
    assert result[0][0]["trace_id"] == 8675
    assert result[0][0]["meta"]["_dd.p.tid"] == "0000000000000055"
    assert result[0][0]["service"] == "my-service"

    requests_resp = await agent.get("/test/session/requests")
    assert requests_resp.status == 200
    requests = await requests_resp.json()
    v1_requests = [request for request in requests if request["url"].endswith("/v1.0/traces")]
    assert len(v1_requests) == 1
    assert v1_requests[0]["headers"]["X-Datadog-Trace-Count"] == "1"


async def test_trace_v1_basic():
    data = msgpack.packb(
        {
            2: "hello",
            11: [
                {
                    1: 1,
                    2: "rum",
                    3: ["some-global", 1, "cool-value"],
                    4: [
                        {
                            1: "my-service",
                            2: "span-name",
                            3: 1,
                            4: 1234,
                            5: 5555,
                            6: 987,
                            7: 150,
                            8: True,
                            9: ["foo", 1, "bar", "fooNum", 3, 3.14],
                            10: "span-type",
                            13: "some-env",
                            14: "my-version",
                            15: "my-component",
                            16: 1,
                        }
                    ],
                    6: bytes(
                        [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x55, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x21, 0xE3]
                    ),
                    7: 4,
                }
            ],
        }
    )
    result = decode_v1(data)
    assert len(result) == 1
    assert len(result[0]) == 1
    result_span = result[0][0]
    assert result_span["service"] == "my-service"
    assert result_span["name"] == "span-name"
    assert result_span["resource"] == "hello"
    assert result_span["span_id"] == 1234
    assert result_span["parent_id"] == 5555
    assert result_span["start"] == 987
    assert result_span["duration"] == 150
    assert result_span["error"] == 1
    assert result_span["meta"] == {
        "foo": "bar",
        "env": "some-env",
        "version": "my-version",
        "component": "my-component",
        "span.kind": "internal",
        "some-global": "cool-value",
        "_dd.p.tid": "0000000000000055",
        "_dd.p.dm": "-4",
        "_dd.origin": "rum",
    }
    assert result_span["metrics"] == {"fooNum": 3.14, "_sampling_priority_v1": 1}
    assert result_span["type"] == "span-type"
    assert result_span["trace_id"] == 8675


async def test_trace_v1_no_sampling_mechanism():
    data = msgpack.packb(
        {
            2: "hello",
            11: [
                {
                    1: 1,
                    2: "rum",
                    3: ["some-global", 1, "cool-value"],
                    4: [
                        {
                            1: "my-service",
                            2: "span-name",
                            3: 1,
                            4: 1234,
                            5: 5555,
                            6: 987,
                            7: 150,
                            8: True,
                            9: ["foo", 1, "bar", "fooNum", 3, 3.14],
                            10: "span-type",
                            13: "some-env",
                            14: "my-version",
                            15: "my-component",
                            16: 1,
                        }
                    ],
                    6: bytes(
                        [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x55, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x21, 0xE3]
                    ),
                }
            ],
        }
    )
    result = decode_v1(data)
    assert len(result) == 1
    assert len(result[0]) == 1
    result_span = result[0][0]
    assert result_span["service"] == "my-service"
    assert result_span["name"] == "span-name"
    assert result_span["resource"] == "hello"
    assert result_span["span_id"] == 1234
    assert result_span["parent_id"] == 5555
    assert result_span["start"] == 987
    assert result_span["duration"] == 150
    assert result_span["error"] == 1
    assert result_span["meta"] == {
        "foo": "bar",
        "env": "some-env",
        "version": "my-version",
        "component": "my-component",
        "span.kind": "internal",
        "some-global": "cool-value",
        "_dd.p.tid": "0000000000000055",
        "_dd.origin": "rum",
    }
    assert result_span["metrics"] == {"fooNum": 3.14, "_sampling_priority_v1": 1}
    assert result_span["type"] == "span-type"
    assert result_span["trace_id"] == 8675


async def test_trace_v1_sampling_mechanism_only_on_first_span():
    """sampling_mechanism (field 7) should set _dd.p.dm only on the first span in the chunk."""
    data = msgpack.packb(
        {
            2: "hello",
            11: [
                {
                    1: 1,
                    4: [
                        {
                            # root span (first in chunk)
                            1: "my-service",
                            2: "root-span",
                            3: 1,
                            4: 1000,
                            5: 0,
                            6: 987,
                            7: 150,
                            8: False,
                            9: [],
                            10: "web",
                        },
                        {
                            # child span (not first in chunk)
                            1: "my-service",
                            2: "child-span",
                            3: 1,
                            4: 2000,
                            5: 1000,
                            6: 990,
                            7: 50,
                            8: False,
                            9: [],
                            10: "web",
                        },
                    ],
                    6: bytes([0x00] * 16),
                    7: 1,
                }
            ],
        }
    )
    result = decode_v1(data)
    assert len(result) == 1
    assert len(result[0]) == 2
    first_span = result[0][0]
    child_span = result[0][1]
    assert first_span["meta"].get("_dd.p.dm") == "-1"
    assert child_span["meta"].get("_dd.p.dm") is None, (
        "non-first spans in a chunk should not have _dd.p.dm set from samplingMechanism"
    )


async def test_trace_v1_span_event():
    data = msgpack.packb(
        {
            11: [
                {
                    4: [
                        {
                            1: "my-service",
                            2: "span-name",
                            3: 1,
                            4: 1234,
                            5: 5555,
                            6: 987,
                            7: 150,
                            10: "span-type",
                            13: "some-env",
                            14: "my-version",
                            15: "my-component",
                            16: 1,
                            12: [
                                {
                                    1: 9876,
                                    2: "event-name",
                                    3: [
                                        "event-key",
                                        1,
                                        "event-value",
                                        "event-key2",
                                        2,
                                        True,
                                        "event-key3",
                                        3,
                                        3.14,
                                        "event-key4",
                                        4,
                                        123,
                                    ],
                                }
                            ],
                        }
                    ],
                    6: bytes(
                        [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x55, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x21, 0xE3]
                    ),
                    7: "-4",
                }
            ]
        }
    )
    result = decode_v1(data)
    assert len(result) == 1
    assert len(result[0]) == 1
    result_span = result[0][0]
    assert result_span["service"] == "my-service"
    assert len(result_span["span_events"]) == 1
    assert result_span["span_events"][0]["name"] == "event-name"
    assert result_span["span_events"][0]["attributes"] == {
        "event-key": {"type": 0, "string_value": "event-value"},
        "event-key2": {"type": 1, "bool_value": True},
        "event-key3": {"type": 3, "double_value": 3.14},
        "event-key4": {"type": 2, "int_value": 123},
    }


async def test_trace_v1_payload_attributes():
    # Payload-level attributes at key 10 (e.g. `_dd.apm_mode`, `_dd.git.commit.sha`)
    # should be decoded and propagated to every span across all chunks.
    data = msgpack.packb(
        {
            10: [
                "_dd.apm_mode",
                1,
                "off",
                "_dd.git.commit.sha",
                1,
                "abc123",
                "payload_num",
                4,
                7,
            ],
            11: [
                {
                    4: [
                        {
                            1: "svc-a",
                            2: "span-a",
                            3: "res-a",
                            4: 1,
                        },
                        {
                            1: "svc-a",
                            2: "span-a2",
                            3: "res-a2",
                            4: 2,
                            9: ["_dd.apm_mode", 1, "on"],  # span-level overrides payload-level
                        },
                    ],
                    6: bytes(
                        [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x55, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x21, 0xE3]
                    ),
                },
                {
                    4: [
                        {
                            1: "svc-b",
                            2: "span-b",
                            3: "res-b",
                            4: 3,
                        }
                    ],
                    6: bytes(
                        [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x55, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x21, 0xE4]
                    ),
                },
            ],
        }
    )
    result = decode_v1(data)
    assert len(result) == 2
    # First chunk, first span — no per-span override, inherits payload-level attrs.
    span_a = result[0][0]
    assert span_a["meta"]["_dd.apm_mode"] == "off"
    assert span_a["meta"]["_dd.git.commit.sha"] == "abc123"
    assert span_a["metrics"]["payload_num"] == 7
    # First chunk, second span — sets `_dd.apm_mode` itself, must win over payload-level.
    span_a2 = result[0][1]
    assert span_a2["meta"]["_dd.apm_mode"] == "on"
    assert span_a2["meta"]["_dd.git.commit.sha"] == "abc123"
    assert span_a2["metrics"]["payload_num"] == 7
    # Second chunk also receives payload-level attrs.
    span_b = result[1][0]
    assert span_b["meta"]["_dd.apm_mode"] == "off"
    assert span_b["meta"]["_dd.git.commit.sha"] == "abc123"
    assert span_b["metrics"]["payload_num"] == 7


async def test_trace_v1_span_links():
    data = msgpack.packb(
        {
            11: [
                {
                    4: [
                        {
                            1: "my-service",
                            2: "span-name",
                            3: 1,
                            4: 1234,
                            5: 5555,
                            6: 987,
                            7: 150,
                            10: "span-type",
                            13: "some-env",
                            14: "my-version",
                            15: "my-component",
                            16: 1,
                            11: [
                                {
                                    1: bytes(
                                        [
                                            0x00,
                                            0x00,
                                            0x00,
                                            0x00,
                                            0x00,
                                            0x00,
                                            0x00,
                                            0x56,
                                            0x00,
                                            0x00,
                                            0x00,
                                            0x00,
                                            0x00,
                                            0x00,
                                            0x21,
                                            0xE4,
                                        ]
                                    ),
                                    2: 1234,
                                    3: [
                                        "some-key",
                                        1,
                                        "potato",
                                        "some-key2",
                                        2,
                                        True,
                                        "some-key3",
                                        3,
                                        3.14,
                                        "some-key4",
                                        4,
                                        123,
                                    ],
                                    4: "some-tracestate",
                                    5: 1,
                                }
                            ],
                        }
                    ],
                    6: bytes(
                        [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x55, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x21, 0xE3]
                    ),
                    7: "-4",
                }
            ]
        }
    )
    result = decode_v1(data)
    assert len(result) == 1
    assert len(result[0]) == 1
    result_span = result[0][0]
    assert result_span["service"] == "my-service"
    assert len(result_span["span_links"]) == 1
    assert result_span["span_links"][0]["trace_id"] == 8676
    assert result_span["span_links"][0]["trace_id_high"] == 86
    assert result_span["span_links"][0]["span_id"] == 1234
    assert result_span["span_links"][0]["attributes"] == {
        "some-key": "potato",
        "some-key2": "true",
        "some-key3": "3.14",
        "some-key4": "123",
    }
    assert result_span["span_links"][0]["tracestate"] == "some-tracestate"
    assert result_span["span_links"][0]["flags"] == 1


@pytest.fixture
def testagent_connection_type():
    if platform.system() == "Windows":
        pytest.skip("Unix domain sockets are not supported on Windows")
    return "uds"


@pytest.mark.skipif(platform.system() == "Windows", reason="Unix domain sockets are not supported on Windows")
async def test_traces_via_uds(
    testagent,
    testagent_uds_socket_path,
    v04_reference_http_trace_payload_headers,
    v04_reference_http_trace_payload_data,
    v04_reference_http_trace_payload_data_raw,
):
    """Test traces can be sent and received via UDS."""
    assert testagent_uds_socket_path.exists(), f"UDS socket does not exist at {testagent_uds_socket_path}"

    resp = await testagent.put(
        "http://localhost/v0.4/traces",
        headers=v04_reference_http_trace_payload_headers,
        data=v04_reference_http_trace_payload_data,
    )
    assert resp.status == 200

    resp = await testagent.get("http://localhost/test/traces")
    assert resp.status == 200
    received_traces = await resp.json()
    assert received_traces == v04_reference_http_trace_payload_data_raw


@pytest.mark.skipif(platform.system() == "Windows", reason="Unix domain sockets are not supported on Windows")
async def test_tcp_available_when_uds_configured(
    testagent,
    testagent_port,
    testagent_uds_socket_path,
    v04_reference_http_trace_payload_headers,
    v04_reference_http_trace_payload_data,
    v04_reference_http_trace_payload_data_raw,
):
    """Configuring a UDS socket must not drop the TCP listener.

    Regression test: setting DD_APM_RECEIVER_SOCKET used to replace the TCP
    listener with a socket-only listener, so clients (and container
    healthchecks) reaching the agent over the published port got connection
    refused. The agent must bind both transports simultaneously.
    """
    assert testagent_uds_socket_path.exists(), f"UDS socket does not exist at {testagent_uds_socket_path}"

    base_url = f"http://127.0.0.1:{testagent_port}"
    async with aiohttp.ClientSession() as tcp_session:
        resp = await tcp_session.put(
            f"{base_url}/v0.4/traces",
            headers=v04_reference_http_trace_payload_headers,
            data=v04_reference_http_trace_payload_data,
        )
        assert resp.status == 200

        resp = await tcp_session.get(f"{base_url}/test/traces")
        assert resp.status == 200
        received_traces = await resp.json()
        assert received_traces == v04_reference_http_trace_payload_data_raw


# Enough entries that the re-serialized body is longer than the compact upstream one.
PROXIED_RATES = {f"service:svc{i:03d},env:": 1.0 for i in range(20)}


@pytest.mark.parametrize("dd_api_key_validation_response", [(200, {"valid": True})])
class TestProxiedTraceResponse:
    """Regression: _forward_request re-serializes the upstream body with json.dumps,
    whose default separators make it longer than the agent's compact JSON. Relaying
    the upstream Content-Length verbatim truncated it into invalid JSON.
    """

    @pytest.fixture
    async def agent_url(self, aiohttp_server):
        """Serve compact JSON from an upstream agent, as the real agent does."""
        compact = json.dumps({"rate_by_service": PROXIED_RATES}, separators=(",", ":"))

        async def handler(request):
            return web.Response(body=compact.encode(), content_type="application/json")

        app = web.Application()
        app.router.add_route("*", "/v0.4/traces", handler)
        server = await aiohttp_server(app)
        yield f"http://127.0.0.1:{server.port}"

    async def test_response_is_not_truncated(
        self,
        agent,
        v04_reference_http_trace_payload_headers,
        v04_reference_http_trace_payload_data,
    ):
        resp = await agent.put(
            "/v0.4/traces",
            headers=v04_reference_http_trace_payload_headers,
            data=v04_reference_http_trace_payload_data,
        )

        assert resp.status == 200
        body = await resp.read()
        # The declared length must describe the body sent, so it stays parseable.
        assert int(resp.headers["Content-Length"]) == len(body)
        assert json.loads(body) == {"rate_by_service": PROXIED_RATES}
