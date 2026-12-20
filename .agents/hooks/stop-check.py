#!/usr/bin/env python3
"""Antigravity Stop verification hook for angryscan.

Contract:
- Always exits 0 with strict camelCase JSON on stdout.
- Pass / skip: {}
- Retry on check failure: {"decision": "continue", "reason": "..."}

Safety guards:
- Opt-in via AGY_STOP_CHECK=1 (or remote/cloud env) because hooks execute
  outside the local terminal sandbox.
- Runs only on top-level normal completions (NO_TOOL_CALL + fullyIdle, not subagents).
- Caps consecutive retries at MAX_RETRIES (3) per conversation to prevent infinite loops.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
import sys

MAX_RETRIES = 3
MAX_REASON_CHARS = 3500


def emit(obj: dict) -> int:
    print(json.dumps(obj))
    return 0


def is_enabled() -> bool:
    return (
        os.environ.get("AGY_STOP_CHECK") == "1"
        or os.environ.get("ANTIGRAVITY_REMOTE") == "1"
        or os.environ.get("ANTIGRAVITY_CLOUD") == "1"
    )


def counter_path(payload: dict) -> Path:
    conv_id = str(payload.get("conversationId") or "default")
    safe_id = re.sub(r"[^A-Za-z0-9_.-]", "_", conv_id)[:80] or "default"
    artifact_dir = payload.get("artifactDirectoryPath")
    if isinstance(artifact_dir, str) and artifact_dir.strip():
        base = Path(artifact_dir) / "scratch"
    else:
        base = Path(os.environ.get("TMPDIR") or "/tmp") / "agy-stop-check"
    base.mkdir(parents=True, exist_ok=True)
    return base / f"stop-check-{safe_id}.count"


def read_count(path: Path) -> int:
    try:
        return int(path.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return 0


def write_count(path: Path, value: int) -> None:
    try:
        path.write_text(f"{value}\n", encoding="utf-8")
    except OSError:
        pass


def clear_count(path: Path) -> None:
    try:
        path.unlink(missing_ok=True)
    except OSError:
        pass


def resolve_repo_root(payload: dict) -> Path:
    cwd = payload.get("cwd")
    if isinstance(cwd, str) and cwd.strip():
        candidate = Path(cwd).resolve()
        if (candidate / "scripts" / "check.sh").is_file():
            return candidate
    return Path(__file__).resolve().parents[2]


def main() -> int:
    if not is_enabled():
        return emit({})

    raw = sys.stdin.read()
    if not raw.strip():
        return emit({})

    try:
        payload = json.loads(raw)
    except json.JSONDecodeError:
        return emit({})

    if not isinstance(payload, dict):
        return emit({})

    if payload.get("terminationReason") != "NO_TOOL_CALL":
        return emit({})
    if payload.get("fullyIdle") is not True:
        return emit({})

    root_id = payload.get("rootConversationId")
    conv_id = payload.get("conversationId")
    if root_id and conv_id and root_id != conv_id:
        return emit({})

    cpath = counter_path(payload)
    attempts = read_count(cpath)
    if attempts >= MAX_RETRIES:
        return emit({})

    repo_root = resolve_repo_root(payload)
    check_script = repo_root / "scripts" / "check.sh"
    if not check_script.is_file():
        return emit({})

    proc = subprocess.run(
        ["bash", str(check_script)],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        check=False,
    )

    if proc.returncode == 0:
        clear_count(cpath)
        return emit({})

    attempts += 1
    write_count(cpath, attempts)

    combined = "\n".join(
        part for part in (proc.stdout.strip(), proc.stderr.strip()) if part
    )
    if len(combined) > MAX_REASON_CHARS:
        combined = "...(truncated)...\n" + combined[-MAX_REASON_CHARS:]

    reason = (
        f"scripts/check.sh failed (exit {proc.returncode}, attempt {attempts}/{MAX_RETRIES}). "
        f"Fix the failures before stopping:\n\n{combined}"
    )
    return emit({"decision": "continue", "reason": reason})


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception:
        print("{}")
        raise SystemExit(0)
