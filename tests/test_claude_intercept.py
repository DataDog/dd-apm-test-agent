import base64
import json
import os
from pathlib import Path
import shutil
import subprocess
from typing import Callable

import pytest


INTERCEPT_PATH = Path(__file__).resolve().parents[1] / "lapdog" / "claude_intercept.mjs"
SESSION_TOKEN = "stdin-regression-session"
LAPDOG_URL = "http://127.0.0.1:9999/"


@pytest.fixture(params=["node", "bun"])
def run_intercept(request: pytest.FixtureRequest, tmp_path: Path) -> Callable[[str], str]:
    runtime = shutil.which(request.param)
    if runtime is None:
        pytest.skip(f"{request.param} is not installed; interceptor runtime coverage skipped")
    preload_flag = "--import" if request.param == "node" else "--preload"
    env = {
        **os.environ,
        "NODE_OPTIONS": "",
        "BUN_OPTIONS": "",
        "DDAPM_INTERCEPT_DEBUG": "false",
        "DDAPM_CLAUDE_DEBUG_LOG": str(tmp_path / "intercept.log"),
        "LAPDOG_SESSION_TOKEN": SESSION_TOKEN,
        "LAPDOG_URL": LAPDOG_URL,
    }

    def run(script: str) -> str:
        result = subprocess.run(
            [runtime, preload_flag, str(INTERCEPT_PATH), "--input-type=module", "--eval", script],
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert result.returncode == 0, result.stderr
        return result.stdout

    return run


@pytest.mark.parametrize("exit_code", [0, 7])
@pytest.mark.parametrize("stdio", ["ignore", "inherit", ["ignore", "pipe", "pipe"], [0, "pipe", "pipe"]])
def test_spawn_without_piped_stdin(run_intercept: Callable[[str], str], stdio: object, exit_code: int) -> None:
    output = run_intercept(
        f"""
        import assert from 'node:assert/strict';
        import cp from 'node:child_process';

        const child = cp.spawn(process.execPath, ['-e', 'process.exit({exit_code})'], {{
            stdio: {json.dumps(stdio)},
            timeout: 5000,
        }});
        assert.equal(child.stdin, null);
        child.on('error', error => {{ throw error; }});
        child.on('close', (code, signal) => console.log(JSON.stringify({{code, signal}})));
        """
    )
    assert json.loads(output) == {"code": exit_code, "signal": None}


@pytest.mark.parametrize("as_buffer", [False, True], ids=["string", "buffer"])
@pytest.mark.parametrize(
    "payload",
    [b'{"hook_event_name":"SessionStart","session_id":"test"}', b"ordinary input\n", b' {"value": 1}\n'],
    ids=["session-start", "text", "ordinary-json"],
)
def test_spawn_with_piped_stdin(run_intercept: Callable[[str], str], payload: bytes, as_buffer: bool) -> None:
    encoded = base64.b64encode(payload).decode("ascii")
    output = run_intercept(
        f"""
        import assert from 'node:assert/strict';
        import cp from 'node:child_process';

        const child = cp.spawn(process.execPath, ['-e', 'process.stdin.pipe(process.stdout)'], {{timeout: 5000}});
        const chunks = [];
        child.stdout.on('data', chunk => chunks.push(chunk));
        child.on('error', error => {{ throw error; }});
        child.on('close', (code, signal) => {{
            assert.equal(code, 0);
            assert.equal(signal, null);
            console.log(Buffer.concat(chunks).toString('base64'));
        }});
        const data = Buffer.from('{encoded}', 'base64');
        child.stdin.write({'data' if as_buffer else 'data.toString()'});
        child.stdin.end();
        """
    )
    received = base64.b64decode(output)
    if b"SessionStart" in payload:
        assert json.loads(received) == {
            **json.loads(payload),
            "lapdog_instrumented": True,
            "lapdog_session_token": SESSION_TOKEN,
        }
    else:
        assert received == payload


def test_spawn_rewrites_hook_url(run_intercept: Callable[[str], str]) -> None:
    output = run_intercept(
        """
        import assert from 'node:assert/strict';
        import cp from 'node:child_process';

        const child = cp.spawn(process.execPath, [
            '-e', 'console.log(JSON.stringify(process.argv.slice(-2)))',
            '--', 'hook-test', '--url=http://localhost:8126/claude/hooks', 'unchanged',
        ], {stdio: ['ignore', 'pipe', 'pipe'], timeout: 5000});
        child.stdout.pipe(process.stdout);
        child.on('error', error => { throw error; });
        child.on('close', (code, signal) => {
            assert.equal(code, 0);
            assert.equal(signal, null);
        });
        """
    )
    assert json.loads(output) == [f"--url={LAPDOG_URL}claude/hooks", "unchanged"]
