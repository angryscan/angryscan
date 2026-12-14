#!/usr/bin/env python3
"""Optional local end-to-end A/B benchmark harness: angryscan M2 vs read-only angryscan-app v1.

Methodology:
- Mixed corpus: TXT + CSV + XLSX + DOCX + ZIP + 256 MiB TXT (or --large-mb N)
- Thread parity: identical --threads N for both M2 and v1
- 1 warmup + 5 measured iterations (configurable), reporting median ms, MB/s, MiB/s, and peak RSS
- Strictly read-only against external angryscan-app / angryscan-core repositories
"""

from __future__ import annotations

import argparse
import json
import os
import shlex
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent.parent
V1_RUNNER_DIR = SCRIPT_DIR / "v1-file-runner"

sys.path.insert(0, str(SCRIPT_DIR))
import generate_corpus  # noqa: E402


def default_threads() -> int:
    return min(4, max(1, os.cpu_count() or 1))


def auto_discover_packs(explicit_packs: list[str]) -> list[str]:
    if explicit_packs:
        return explicit_packs

    candidates: list[Path] = []
    env_dir = os.environ.get("ADS_PACKS_DIR")
    if env_dir:
        candidates.append(Path(env_dir))
    candidates.append(REPO_ROOT.parent / "angryscan-detectors" / "dist")
    candidates.append(REPO_ROOT / "packs")

    for cand in candidates:
        if cand.is_dir() and any(cand.glob("*.adspack")):
            return [str(cand)]
        if cand.is_file() and cand.suffix == ".adspack":
            return [str(cand)]
    return []


def auto_discover_pubkeys(explicit_pubkeys: list[str]) -> list[str]:
    if explicit_pubkeys:
        return explicit_pubkeys

    found: list[str] = []
    for cand in (
        REPO_ROOT.parent / "angryscan-detectors" / "dist" / "dev.pub",
        REPO_ROOT.parent / "angryscan-detectors" / "keys" / "official.pub",
    ):
        if cand.is_file():
            found.append(str(cand))
    return found


def compute_corpus_stats(corpus_dir: Path) -> tuple[int, int]:
    total_bytes = 0
    file_count = 0
    for root, _, filenames in os.walk(corpus_dir):
        for name in filenames:
            p = Path(root) / name
            if p.is_file():
                total_bytes += p.stat().st_size
                file_count += 1
    return total_bytes, file_count


def ensure_m2_binary(m2_bin_arg: Path | None) -> Path:
    if m2_bin_arg is not None:
        if not m2_bin_arg.is_file():
            raise FileNotFoundError(f"Specified --m2-bin does not exist: {m2_bin_arg}")
        return m2_bin_arg

    print("[M2] Building release binary (cargo build --release -p ads-cli)...", file=sys.stderr)
    subprocess.run(
        ["cargo", "build", "--release", "-p", "ads-cli"],
        cwd=REPO_ROOT,
        check=True,
    )
    exe_name = "angryscan.exe" if os.name == "nt" else "angryscan"
    bin_path = REPO_ROOT / "target" / "release" / exe_name
    if not bin_path.is_file():
        raise FileNotFoundError(f"Built M2 binary not found at {bin_path}")
    return bin_path


def run_timed_subprocess(cmd: list[str]) -> tuple[int, str, str, float, int | None]:
    t0 = time.perf_counter_ns()
    peak_rss_kib: int | None = None

    if hasattr(os, "wait4"):
        with (
            tempfile.TemporaryFile(mode="w+t", encoding="utf-8", errors="replace") as out_f,
            tempfile.TemporaryFile(mode="w+t", encoding="utf-8", errors="replace") as err_f,
        ):
            proc = subprocess.Popen(
                cmd,
                stdout=out_f,
                stderr=err_f,
                text=True,
            )
            _, status, rusage = os.wait4(proc.pid, 0)
            elapsed_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
            out_f.seek(0)
            err_f.seek(0)
            stdout = out_f.read()
            stderr = err_f.read()
            if os.WIFEXITED(status):
                rc = os.WEXITSTATUS(status)
            elif os.WIFSIGNALED(status):
                rc = 128 + os.WTERMSIG(status)
            else:
                rc = 1
            proc.returncode = rc
            if rusage.ru_maxrss > 0:
                if sys.platform == "darwin":
                    peak_rss_kib = rusage.ru_maxrss // 1024
                else:
                    peak_rss_kib = rusage.ru_maxrss
    else:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        stdout, stderr = proc.communicate()
        elapsed_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
        rc = proc.returncode

    return rc, stdout, stderr, elapsed_ms, peak_rss_kib


def run_m2_benchmark(
    m2_bin: Path,
    corpus_dir: Path,
    total_bytes: int,
    threads: int,
    warmup: int,
    iterations: int,
    packs: list[str],
    pubkeys: list[str],
    allow_untrusted: bool,
    memory_profile: str,
) -> dict[str, Any]:
    iteration_ms: list[float] = []
    peak_rss_kib: int | None = None
    findings = 0
    affected_objects = 0

    total_passes = warmup + iterations
    for pass_idx in range(total_passes):
        is_warmup = pass_idx < warmup
        label = f"warmup {pass_idx + 1}/{warmup}" if is_warmup else f"iter {pass_idx - warmup + 1}/{iterations}"
        with tempfile.TemporaryDirectory(prefix="ads-m2-ab-ws-") as ws_tmp:
            ws_dir = Path(ws_tmp)
            key_path = ws_dir / "bench_master.key"
            key_path.write_text(os.urandom(32).hex() + "\n", encoding="utf-8")
            if os.name == "posix":
                os.chmod(key_path, 0o600)
            config_toml = (
                "schema_version = 1\n\n"
                "[key_provider]\n"
                'mode = "key_file"\n'
                f"path = {json.dumps(str(key_path))}\n"
            )
            (ws_dir / "config.toml").write_text(config_toml, encoding="utf-8")

            cmd = [
                str(m2_bin),
                "--workspace",
                ws_tmp,
                "--quiet",
                "--json",
            ]
            if allow_untrusted:
                cmd.append("--allow-untrusted-packs")
            cmd.extend(
                [
                    "scan",
                    "--threads",
                    str(threads),
                    "--memory-profile",
                    memory_profile,
                ]
            )
            for p in packs:
                cmd.extend(["--packs", p])
            for k in pubkeys:
                cmd.extend(["--pubkey", k])
            cmd.append(str(corpus_dir))

            rc, stdout, stderr, elapsed_ms, rss_kib = run_timed_subprocess(cmd)
            if rc != 0:
                raise RuntimeError(
                    f"M2 scan failed on {label} (exit {rc}):\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
                )

            payload = json.loads(stdout.strip())
            findings = int(payload.get("total_occurrences", 0))
            affected_objects = int(payload.get("affected_objects", 0))

            if not is_warmup:
                iteration_ms.append(round(elapsed_ms, 3))
                if rss_kib is not None:
                    peak_rss_kib = rss_kib if peak_rss_kib is None else max(peak_rss_kib, rss_kib)

            print(
                f"[M2] {label}: {elapsed_ms:.2f} ms (findings={findings}, affected={affected_objects})",
                file=sys.stderr,
            )

    median_ms = statistics.median(iteration_ms)
    median_secs = max(median_ms / 1000.0, 1e-9)
    return {
        "engine": f"angryscan-m2 ({memory_profile})",
        "total_bytes": total_bytes,
        "threads": threads,
        "warmup": warmup,
        "iterations": iterations,
        "iteration_ms": iteration_ms,
        "median_ms": round(median_ms, 3),
        "throughput_mb_s": round((total_bytes / 1_000_000.0) / median_secs, 2),
        "throughput_mib_s": round((total_bytes / 1_048_576.0) / median_secs, 2),
        "findings": findings,
        "affected_objects": affected_objects,
        "peak_rss_kib": peak_rss_kib,
    }


def resolve_angryscan_app_dir(explicit_dir: Path | None) -> Path | None:
    if explicit_dir is not None:
        return explicit_dir.resolve()
    env_dir = os.environ.get("ANGRYSCAN_APP_DIR")
    if env_dir:
        return Path(env_dir).resolve()
    default_dir = (REPO_ROOT.parent / "angryscan-app").resolve()
    return default_dir if default_dir.exists() else None


def run_v1_benchmark(
    app_dir: Path | None,
    corpus_dir: Path,
    threads: int,
    warmup: int,
    iterations: int,
    v1_engine: str,
    gradle_user_home: Path,
) -> tuple[dict[str, Any] | None, str | None]:
    if app_dir is None or not app_dir.is_dir():
        return None, (
            "angryscan-app directory not found "
            "(pass --angryscan-app-dir or set ANGRYSCAN_APP_DIR)"
        )

    gradlew_name = "gradlew.bat" if os.name == "nt" else "gradlew"
    gradlew = app_dir / gradlew_name
    if not gradlew.is_file():
        return None, f"Gradle wrapper not found in {app_dir} ({gradlew})"

    lib_app_dir = app_dir / "desktop" / "build" / "compose" / "binaries" / "main" / "app" / "AngryDataScanner" / "lib" / "app"
    if not lib_app_dir.is_dir() or not any(lib_app_dir.glob("*.jar")):
        return None, (
            f"Prebuilt v1 JARs not found at {lib_app_dir}. "
            f"Build read-only in angryscan-app via: "
            f"{gradlew} -p {app_dir} :desktop:createDistributable"
        )

    gradle_user_home.mkdir(parents=True, exist_ok=True)
    runner_args = (
        f"--threads={threads} --warmup={warmup} --iterations={iterations} "
        f"--engine={v1_engine} {shlex.quote(str(corpus_dir))}"
    )
    cmd = [
        str(gradlew),
        "-p",
        str(V1_RUNNER_DIR),
        "-g",
        str(gradle_user_home),
        "--no-daemon",
        "--console=plain",
        f"-PangryscanAppDir={app_dir}",
        f"-PangryscanAppLibDir={lib_app_dir}",
        "run",
        f"--args={runner_args}",
    ]
    print(f"[v1] Running read-only v1-file-runner ({v1_engine}, threads={threads})...", file=sys.stderr)
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(
            f"v1-file-runner failed (exit {proc.returncode}):\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )

    for line in proc.stdout.splitlines():
        if line.startswith("JSON_RESULT:"):
            raw_json = line[len("JSON_RESULT:") :]
            data = json.loads(raw_json)
            data["engine"] = f"angryscan-v1 ({v1_engine})"
            return data, None

    raise RuntimeError(
        f"v1-file-runner completed without JSON_RESULT line.\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    )


def fmt_rss(kib: int | None) -> str:
    if kib is None:
        return "N/A"
    return f"{kib / 1024.0:.1f} MiB"


def render_markdown_table(
    total_bytes: int,
    threads: int,
    warmup: int,
    iterations: int,
    m2: dict[str, Any],
    v1: dict[str, Any] | None,
    v1_skip_reason: str | None,
) -> str:
    lines = [
        "## M2 vs v1 End-to-End File-Pipeline A/B Benchmark",
        "",
        f"- **Corpus size:** {total_bytes:,} bytes ({total_bytes / (1024 * 1024):.2f} MiB)",
        f"- **Threads:** {threads} | **Warmup:** {warmup} | **Measured iterations:** {iterations}",
        "",
        "| Runner | Median (ms) | Throughput (MB/s) | Throughput (MiB/s) | Peak RSS | Findings |",
        "|---|---:|---:|---:|---:|---:|",
        (
            f"| {m2['engine']} | {m2['median_ms']:.2f} | {m2['throughput_mb_s']:.2f} | "
            f"{m2['throughput_mib_s']:.2f} | {fmt_rss(m2.get('peak_rss_kib'))} | {m2['findings']} |"
        ),
    ]

    if v1 is not None:
        lines.append(
            f"| {v1['engine']} | {v1['median_ms']:.2f} | {v1['throughput_mb_s']:.2f} | "
            f"{v1['throughput_mib_s']:.2f} | {fmt_rss(v1.get('peak_rss_kib'))} | {v1['findings']} |"
        )
        speedup = m2["throughput_mb_s"] / max(v1["throughput_mb_s"], 1e-9)
        lines.extend(["", f"- **Speedup (M2 / v1):** `{speedup:.2f}x`"])
    elif v1_skip_reason:
        lines.extend(["", f"- **v1 skipped:** {v1_skip_reason}"])

    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Local end-to-end A/B benchmark: angryscan M2 vs read-only angryscan-app v1."
    )
    parser.add_argument("--corpus-dir", type=Path, default=None, help="Existing corpus directory (auto-generated in temp dir if omitted)")
    parser.add_argument("--large-mb", type=int, default=256, help="Size in MiB for generated large file (default: 256)")
    parser.add_argument("--threads", type=int, default=default_threads(), help="Worker thread count for both M2 and v1")
    parser.add_argument("--warmup", type=int, default=1, help="Warmup iterations (default: 1)")
    parser.add_argument("--iterations", type=int, default=5, help="Measured iterations (default: 5)")
    parser.add_argument("--packs", action="append", default=[], help="Explicit .adspack file or directory (repeatable)")
    parser.add_argument("--pubkey", action="append", default=[], help="Explicit Ed25519 pubkey path or hex (repeatable)")
    parser.add_argument("--allow-untrusted-packs", action="store_true", help="Pass --allow-untrusted-packs to M2")
    parser.add_argument("--memory-profile", choices=("quiet", "balanced", "fast"), default="balanced", help="M2 memory profile (default: balanced)")
    parser.add_argument("--m2-bin", type=Path, default=None, help="Prebuilt M2 angryscan binary path")
    parser.add_argument("--angryscan-app-dir", type=Path, default=None, help="Path to local read-only angryscan-app clone")
    parser.add_argument(
        "--gradle-user-home",
        type=Path,
        default=Path(os.environ.get("GRADLE_USER_HOME") or (Path.home() / ".gradle")),
        help="Gradle user home passed via -g so angryscan-app is never written to",
    )
    parser.add_argument("--v1-engine", choices=("v1-chain", "kotlin"), default="v1-chain", help="v1 engine mode (default: v1-chain)")
    parser.add_argument("--skip-v1", action="store_true", help="Run M2 benchmark only")
    parser.add_argument("--json-out", type=Path, default=None, help="Optional path to write JSON benchmark report")
    args = parser.parse_args()

    if args.threads < 1:
        parser.error("--threads must be >= 1")
    if args.warmup < 0:
        parser.error("--warmup must be >= 0")
    if args.iterations < 1:
        parser.error("--iterations must be >= 1")
    if args.large_mb < 1:
        parser.error("--large-mb must be >= 1")

    packs = auto_discover_packs(args.packs)
    if not packs:
        print(
            "ERROR: No .adspack files found. Pass --packs <PATH> (or set ADS_PACKS_DIR / place ../angryscan-detectors/dist).",
            file=sys.stderr,
        )
        return 1
    pubkeys = auto_discover_pubkeys(args.pubkey)

    m2_bin = ensure_m2_binary(args.m2_bin)

    temp_corpus_ctx: tempfile.TemporaryDirectory[str] | None = None
    try:
        if args.corpus_dir is not None:
            corpus_dir = args.corpus_dir.resolve()
            if not corpus_dir.is_dir():
                print(f"ERROR: --corpus-dir does not exist: {corpus_dir}", file=sys.stderr)
                return 1
        else:
            temp_corpus_ctx = tempfile.TemporaryDirectory(prefix="ads-ab-corpus-")
            tmp_root = Path(temp_corpus_ctx.name)
            corpus_dir = tmp_root / "files"
            manifest_path = tmp_root / "corpus_manifest.json"
            print(
                f"[Corpus] Generating mixed corpus (--large-mb {args.large_mb}) in {corpus_dir}...",
                file=sys.stderr,
            )
            generate_corpus.generate_corpus(
                out_dir=corpus_dir,
                large_mb=args.large_mb,
                manifest_path=manifest_path,
            )

        total_bytes, file_count = compute_corpus_stats(corpus_dir)
        if file_count == 0:
            print(f"ERROR: No files found in {corpus_dir}", file=sys.stderr)
            return 1

        m2_result = run_m2_benchmark(
            m2_bin=m2_bin,
            corpus_dir=corpus_dir,
            total_bytes=total_bytes,
            threads=args.threads,
            warmup=args.warmup,
            iterations=args.iterations,
            packs=packs,
            pubkeys=pubkeys,
            allow_untrusted=args.allow_untrusted_packs,
            memory_profile=args.memory_profile,
        )

        v1_result: dict[str, Any] | None = None
        v1_skip_reason: str | None = None
        if args.skip_v1:
            v1_skip_reason = "skipped via --skip-v1"
        else:
            app_dir = resolve_angryscan_app_dir(args.angryscan_app_dir)
            v1_result, v1_skip_reason = run_v1_benchmark(
                app_dir=app_dir,
                corpus_dir=corpus_dir,
                threads=args.threads,
                warmup=args.warmup,
                iterations=args.iterations,
                v1_engine=args.v1_engine,
                gradle_user_home=args.gradle_user_home,
            )
            if v1_skip_reason:
                print(f"[v1] Skipped: {v1_skip_reason}", file=sys.stderr)

        table = render_markdown_table(
            total_bytes=total_bytes,
            threads=args.threads,
            warmup=args.warmup,
            iterations=args.iterations,
            m2=m2_result,
            v1=v1_result,
            v1_skip_reason=v1_skip_reason,
        )
        print()
        print(table)

        if args.json_out is not None:
            report = {
                "corpus_dir": str(corpus_dir),
                "file_count": file_count,
                "total_bytes": total_bytes,
                "threads": args.threads,
                "warmup": args.warmup,
                "iterations": args.iterations,
                "m2": m2_result,
                "v1": v1_result,
                "v1_skip_reason": v1_skip_reason,
                "speedup_m2_over_v1": (
                    round(m2_result["throughput_mb_s"] / max(v1_result["throughput_mb_s"], 1e-9), 2)
                    if v1_result is not None
                    else None
                ),
            }
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(
                json.dumps(report, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
    finally:
        if temp_corpus_ctx is not None:
            temp_corpus_ctx.cleanup()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
