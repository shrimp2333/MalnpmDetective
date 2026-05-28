#!/usr/bin/env python3
"""Minimal real-world NPM scan pipeline for MalnpmDetective.

Given NPM package names, this script downloads package tarballs without running
npm lifecycle scripts, safely extracts them, runs package.json script analysis,
extracts deterministic package features, and predicts maliciousness with the
existing TabPFN prediction path.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable
from urllib.parse import quote

import requests


PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = Path(__file__).resolve().parent
DEFAULT_WORK_DIR = Path("/gongjinnan/malnpmdetective_live_scan")
DEFAULT_REGISTRY = "https://registry.npmjs.org"
DEFAULT_CHANGES_FEED = "https://replicate.npmjs.com/_changes"


@dataclass
class DownloadRecord:
    spec: str
    name: str
    version: str
    package_id: str
    tarball_url: str
    tarball_path: str
    package_dir: str
    shasum: str | None
    integrity: str | None
    status: str
    error: str | None = None


def parse_package_spec(spec: str) -> tuple[str, str | None]:
    """Parse npm specs in forms: name, name@version, @scope/name, @scope/name@version."""
    s = spec.strip()
    if not s:
        raise ValueError("empty package spec")
    if s.startswith("@"):
        idx = s.rfind("@")
        if idx > 0:
            return s[:idx], s[idx + 1 :]
        return s, None
    if "@" in s:
        name, version = s.rsplit("@", 1)
        return name, version
    return s, None


def safe_package_id(name: str, version: str) -> str:
    raw = f"{name.replace('/', '#')}-{version}"
    return re.sub(r"[^A-Za-z0-9._@#-]+", "_", raw)


def read_package_specs(args: argparse.Namespace) -> list[str]:
    specs: list[str] = []
    if args.packages:
        specs.extend(args.packages)
    if args.package_file:
        with open(args.package_file, "r", encoding="utf-8") as f:
            for line in f:
                item = line.strip()
                if not item or item.startswith("#"):
                    continue
                specs.append(item)
    seen: set[str] = set()
    out: list[str] = []
    for spec in specs:
        if spec not in seen:
            out.append(spec)
            seen.add(spec)
    return out


def registry_url(registry: str, package_name: str) -> str:
    return f"{registry.rstrip('/')}/{quote(package_name, safe='@')}"


def fetch_package_metadata(registry: str, name: str, timeout: int) -> dict:
    url = registry_url(registry, name)
    resp = requests.get(url, timeout=timeout)
    resp.raise_for_status()
    return resp.json()


def resolve_version(metadata: dict, requested_version: str | None) -> str:
    if requested_version:
        if requested_version not in metadata.get("versions", {}):
            raise ValueError(f"version not found: {requested_version}")
        return requested_version
    latest = metadata.get("dist-tags", {}).get("latest")
    if not latest:
        raise ValueError("metadata has no dist-tags.latest")
    return latest


def parse_npm_time(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        if value.endswith("Z"):
            value = value[:-1] + "+00:00"
        return datetime.fromisoformat(value).astimezone(timezone.utc)
    except ValueError:
        return None


def resolve_recent_version(metadata: dict, cutoff: datetime) -> str:
    """Choose the newest version whose publish time is within the cutoff window.

    If metadata was recently modified but no version timestamp is available in
    the window, fall back to dist-tags.latest so the current installable version
    is still scanned.
    """
    time_map = metadata.get("time", {}) or {}
    versions = metadata.get("versions", {}) or {}
    candidates: list[tuple[datetime, str]] = []
    for version in versions:
        ts = parse_npm_time(time_map.get(version))
        if ts and ts >= cutoff:
            candidates.append((ts, version))
    if candidates:
        candidates.sort(reverse=True)
        return candidates[0][1]
    return resolve_version(metadata, None)


def download_file(url: str, output: Path, timeout: int, force: bool) -> None:
    if output.exists() and not force:
        return
    output.parent.mkdir(parents=True, exist_ok=True)
    with requests.get(url, stream=True, timeout=timeout) as resp:
        resp.raise_for_status()
        tmp = output.with_suffix(output.suffix + ".tmp")
        with open(tmp, "wb") as f:
            for chunk in resp.iter_content(chunk_size=1024 * 1024):
                if chunk:
                    f.write(chunk)
        tmp.replace(output)


def is_safe_tar_member(dest: Path, member: tarfile.TarInfo) -> bool:
    if member.name.startswith("/") or member.name.startswith("\\"):
        return False
    target = (dest / member.name).resolve()
    try:
        target.relative_to(dest.resolve())
    except ValueError:
        return False
    if member.issym() or member.islnk():
        return False
    return True


def safe_extract_tarball(tarball: Path, dest: Path, force: bool) -> None:
    if dest.exists() and any(dest.iterdir()) and not force:
        return
    if dest.exists() and force:
        import shutil

        shutil.rmtree(dest)
    dest.mkdir(parents=True, exist_ok=True)
    with tarfile.open(tarball, "r:*") as tar:
        for member in tar.getmembers():
            if not is_safe_tar_member(dest, member):
                print(f"[WARN] skipped unsafe tar member: {member.name}", flush=True)
                continue
            tar.extract(member, path=dest, set_attrs=False)


def download_and_extract(
    specs: Iterable[str],
    *,
    registry: str,
    tarball_dir: Path,
    packages_dir: Path,
    timeout: int,
    force: bool,
) -> list[DownloadRecord]:
    records: list[DownloadRecord] = []
    for spec in specs:
        print(f"[download] {spec}", flush=True)
        try:
            name, requested_version = parse_package_spec(spec)
            metadata = fetch_package_metadata(registry, name, timeout)
            version = resolve_version(metadata, requested_version)
            version_meta = metadata["versions"][version]
            dist = version_meta.get("dist", {})
            tarball_url = dist.get("tarball")
            if not tarball_url:
                raise ValueError("version metadata has no dist.tarball")
            package_id = safe_package_id(name, version)
            tarball_path = tarball_dir / f"{package_id}.tgz"
            package_dir = packages_dir / package_id
            download_file(tarball_url, tarball_path, timeout, force)
            safe_extract_tarball(tarball_path, package_dir, force)
            records.append(
                DownloadRecord(
                    spec=spec,
                    name=name,
                    version=version,
                    package_id=package_id,
                    tarball_url=tarball_url,
                    tarball_path=str(tarball_path),
                    package_dir=str(package_dir),
                    shasum=dist.get("shasum"),
                    integrity=dist.get("integrity"),
                    status="ok",
                )
            )
        except Exception as exc:
            print(f"[ERROR] failed {spec}: {exc}", flush=True)
            records.append(
                DownloadRecord(
                    spec=spec,
                    name=parse_package_spec(spec)[0] if spec else "",
                    version="",
                    package_id="",
                    tarball_url="",
                    tarball_path="",
                    package_dir="",
                    shasum=None,
                    integrity=None,
                    status="failed",
                    error=str(exc),
                )
            )
    return records


def fetch_changes(
    changes_feed: str,
    since: str | int | None,
    limit: int,
    timeout: int,
    *,
    descending: bool = False,
) -> dict:
    params = {"limit": str(limit)}
    if since is not None:
        params["since"] = str(since)
    if descending:
        params["descending"] = "true"
    resp = requests.get(changes_feed, params=params, timeout=timeout)
    resp.raise_for_status()
    return resp.json()


def fetch_current_seq(changes_feed: str, timeout: int) -> str | int:
    data = fetch_changes(changes_feed, since=None, limit=1, timeout=timeout, descending=True)
    return data.get("last_seq")


def resolve_changed_package_spec(registry: str, name: str, timeout: int) -> str:
    metadata = fetch_package_metadata(registry, name, timeout)
    version = resolve_version(metadata, None)
    return f"{name}@{version}"


def capture_changes_batch(
    *,
    since: str | int,
    registry: str,
    changes_feed: str,
    changes_limit: int,
    timeout: int,
    tarball_dir: Path,
    packages_dir: Path,
    force: bool,
    max_packages_per_round: int | None = None,
) -> tuple[str | int, list[str], list[DownloadRecord], int]:
    data = fetch_changes(changes_feed, since=since, limit=changes_limit, timeout=timeout)
    changes = data.get("results", [])
    next_seq = data.get("last_seq", since)
    specs: list[str] = []
    records: list[DownloadRecord] = []
    seen: set[str] = set()
    for item in changes:
        if max_packages_per_round and len(specs) >= max_packages_per_round:
            break
        name = item.get("id")
        if not name or item.get("deleted") or name in seen:
            continue
        seen.add(name)
        try:
            spec = resolve_changed_package_spec(registry, name, timeout)
            print(f"[watch] capture {spec} seq={item.get('seq')}", flush=True)
            rec = download_and_extract(
                [spec],
                registry=registry,
                tarball_dir=tarball_dir,
                packages_dir=packages_dir,
                timeout=timeout,
                force=force,
            )[0]
            records.append(rec)
            if rec.status == "ok":
                specs.append(spec)
        except Exception as exc:
            print(f"[WARN] skip changed package {name}: {exc}", flush=True)
            continue
    return next_seq, specs, records, len(changes)


def copy_records_to_round(records: list[DownloadRecord], round_packages_dir: Path) -> None:
    if round_packages_dir.exists():
        shutil.rmtree(round_packages_dir)
    round_packages_dir.mkdir(parents=True, exist_ok=True)
    for rec in records:
        if rec.status != "ok" or not rec.package_dir:
            continue
        src = Path(rec.package_dir)
        if not src.exists():
            continue
        dst = round_packages_dir / src.name
        if dst.exists():
            shutil.rmtree(dst)
        shutil.copytree(src, dst, symlinks=False)


def run_cmd(cmd: list[str], *, cwd: Path | None = None) -> None:
    print(f"[cmd] {' '.join(cmd)}", flush=True)
    subprocess.run(cmd, cwd=str(cwd) if cwd else None, check=True)


def run_script_analysis(args: argparse.Namespace, run_dirs: dict[str, Path]) -> None:
    cmd = [
        sys.executable,
        str(SRC_ROOT / "cli.py"),
        "script-analysis",
        "-d",
        run_dirs["dataset_name"],
        "--model",
        args.model,
        "--delay",
        str(args.delay),
        "--max-retries",
        str(args.max_retries),
        "--retry-delay",
        str(args.retry_delay),
    ]
    env_settings = None
    run_cmd(cmd, cwd=SRC_ROOT)


def run_feature_extract(packages_dir: Path, feature_dir: Path, feature_pos_dir: Path, script_dir: Path) -> None:
    feature_dir.mkdir(parents=True, exist_ok=True)
    feature_pos_dir.mkdir(parents=True, exist_ok=True)
    cmd = [
        "npm",
        "run",
        "start",
        "--",
        "-d",
        str(packages_dir),
        str(feature_dir),
        str(feature_pos_dir),
        str(script_dir),
    ]
    run_cmd(cmd, cwd=SRC_ROOT / "featureExtract")


def run_tabpfn_predict(args: argparse.Namespace, feature_dir: Path, results_dir: Path) -> Path:
    output_path = results_dir / "predictions_tabpfn.json"
    cmd = [
        sys.executable,
        str(SRC_ROOT / "classify" / "classify.py"),
        "--predict",
        "--benign-dir",
        str(Path(args.benign_features).resolve()),
        "--malicious-dir",
        str(Path(args.malicious_features).resolve()),
        "--unknown-dir",
        str(feature_dir),
        "--results-dir",
        str(results_dir),
        "--predict-output",
        str(output_path),
        "--device",
        args.device,
        "--random-state",
        str(args.random_state),
    ]
    run_cmd(cmd)
    return output_path


def run_rf_predict(args: argparse.Namespace, feature_dir: Path, results_dir: Path) -> Path:
    output_path = results_dir / "predictions_rf.json"
    cmd = [
        sys.executable,
        str(SRC_ROOT / "classify" / "predict_rf_deploy.py"),
        "--model",
        str(Path(args.rf_model).expanduser().resolve()),
        "--unknown-dir",
        str(feature_dir),
        "--output",
        str(output_path),
    ]
    run_cmd(cmd)
    return output_path


def write_manifest(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)


def run_analysis_pipeline(args: argparse.Namespace, packages_dir: Path, run_root: Path) -> Path | None:
    script_dir = run_root / "scriptAnalysis"
    feature_dir = run_root / "features"
    feature_pos_dir = run_root / "featurePositions"
    results_dir = run_root / "results"
    for d in (script_dir, feature_dir, feature_pos_dir, results_dir):
        d.mkdir(parents=True, exist_ok=True)

    if not args.skip_script_analysis:
        analyzer = SRC_ROOT / "scriptAnalysis" / "batch_package_json_analyzer.py"
        cmd = [
            sys.executable,
            str(analyzer),
            "--input_dir",
            str(packages_dir),
            "--output_dir",
            str(script_dir),
            "--model",
            args.model,
            "--delay",
            str(args.delay),
            "--max_retries",
            str(args.max_retries),
            "--retry_delay",
            str(args.retry_delay),
        ]
        run_cmd(cmd)

    if not args.skip_extract:
        run_feature_extract(packages_dir, feature_dir, feature_pos_dir, script_dir)

    if args.skip_predict:
        return None
    if args.rf_model:
        return run_rf_predict(args, feature_dir, results_dir)
    return run_tabpfn_predict(args, feature_dir, results_dir)


def run_watch_mode(args: argparse.Namespace) -> None:
    run_name = args.run_name or time.strftime("watch_%Y%m%d_%H%M%S")
    run_root = Path(args.work_dir).expanduser().resolve() / run_name
    tarball_dir = run_root / "tarballs"
    archive_packages_dir = run_root / "packages_archive"
    rounds_dir = run_root / "rounds"
    state_path = run_root / "watch_state.json"
    for d in (tarball_dir, archive_packages_dir, rounds_dir):
        d.mkdir(parents=True, exist_ok=True)

    if args.since_seq is not None:
        since = args.since_seq
    elif args.resume and state_path.exists():
        since = json.loads(state_path.read_text(encoding="utf-8")).get("last_seq")
    else:
        since = fetch_current_seq(args.changes_feed, args.timeout)
        print(f"[watch] starting from current seq={since}; future changes only", flush=True)

    start_time = time.time()
    end_time = start_time + args.watch_seconds if args.watch_seconds else None
    round_idx = 0
    total_captured = 0
    total_changes = 0

    while True:
        if end_time and time.time() >= end_time:
            print("[watch] reached watch_seconds limit", flush=True)
            break
        round_idx += 1
        print(f"[watch] round={round_idx} since={since}", flush=True)
        try:
            next_seq, specs, records, n_changes = capture_changes_batch(
                since=since,
                registry=args.registry,
                changes_feed=args.changes_feed,
                changes_limit=args.changes_limit,
                timeout=args.timeout,
                tarball_dir=tarball_dir,
                packages_dir=archive_packages_dir,
                force=args.force,
                max_packages_per_round=args.max_packages_per_round,
            )
            total_changes += n_changes
            since = next_seq
            total_captured += len(specs)
            round_root = rounds_dir / f"round_{round_idx:06d}"
            round_root.mkdir(parents=True, exist_ok=True)
            write_manifest(round_root / "download_manifest.json", [asdict(r) for r in records])
            if records:
                round_packages_dir = round_root / "packages"
                copy_records_to_round(records, round_packages_dir)
                predictions_path = run_analysis_pipeline(args, round_packages_dir, round_root)
            else:
                predictions_path = None
            state = {
                "mode": "watch",
                "run_name": run_name,
                "run_root": str(run_root),
                "last_seq": since,
                "round": round_idx,
                "total_changes_seen": total_changes,
                "total_captured": total_captured,
                "last_round_specs": specs,
                "last_predictions_path": str(predictions_path) if predictions_path else None,
                "updated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            }
            write_manifest(state_path, state)
        except Exception as exc:
            print(f"[ERROR] watch round failed: {exc}", flush=True)
            if args.stop_on_error:
                raise
        if args.watch_once:
            break
        time.sleep(args.poll_interval)

    print(f"[OK] watch root: {run_root}", flush=True)
    print(f"[OK] state: {state_path}", flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Download NPM packages and run the minimal MalnpmDetective deployment pipeline."
    )
    parser.add_argument("--packages", nargs="*", help="package specs, e.g. lodash or @scope/pkg@1.0.0")
    parser.add_argument("--package-file", help="text file with one package spec per line")
    parser.add_argument("--watch", action="store_true", help="watch npm changes feed and capture packages immediately")
    parser.add_argument("--watch-once", action="store_true", help="watch mode: run one polling round and exit")
    parser.add_argument("--watch-seconds", type=int, default=None, help="watch mode: stop after N seconds")
    parser.add_argument("--poll-interval", type=float, default=60.0, help="watch mode polling interval seconds")
    parser.add_argument("--since-seq", default=None, help="watch mode: start from a specific npm changes seq")
    parser.add_argument("--resume", action="store_true", help="watch mode: resume from watch_state.json if present")
    parser.add_argument("--stop-on-error", action="store_true", help="watch mode: stop on first round error")
    parser.add_argument(
        "--max-packages-per-round",
        type=int,
        default=None,
        help="watch mode: cap captured packages per polling round",
    )
    parser.add_argument(
        "--changes-feed",
        default=DEFAULT_CHANGES_FEED,
        help=f"npm replicate changes feed (default: {DEFAULT_CHANGES_FEED})",
    )
    parser.add_argument(
        "--changes-limit",
        type=int,
        default=5000,
        help="number of recent changes to inspect when collecting packages (default: 5000)",
    )
    parser.add_argument("--work-dir", default=str(DEFAULT_WORK_DIR), help=f"default: {DEFAULT_WORK_DIR}")
    parser.add_argument("--run-name", default=None, help="run directory name; default: timestamp")
    parser.add_argument("--registry", default=DEFAULT_REGISTRY, help=f"default: {DEFAULT_REGISTRY}")
    parser.add_argument("--timeout", type=int, default=60, help="HTTP timeout in seconds")
    parser.add_argument("--force", action="store_true", help="overwrite existing tarballs/extracted dirs")
    parser.add_argument("--skip-download", action="store_true", help="reuse existing packages directory")
    parser.add_argument("--skip-script-analysis", action="store_true", help="skip LLM package.json analysis")
    parser.add_argument("--skip-extract", action="store_true", help="skip static feature extraction")
    parser.add_argument("--skip-predict", action="store_true", help="skip TabPFN prediction")
    parser.add_argument(
        "--rf-model",
        default=None,
        help="saved RF deployment model; if set, use RF prediction instead of fitting TabPFN",
    )
    parser.add_argument("--model", default="deepseek-v4-flash", help="LLM model for script analysis")
    parser.add_argument("--delay", type=float, default=1.0, help="delay between package.json analyses")
    parser.add_argument("--max-retries", type=int, default=3, help="LLM API max retries")
    parser.add_argument("--retry-delay", type=float, default=2.0, help="LLM API retry delay")
    parser.add_argument(
        "--benign-features",
        default=str(PROJECT_ROOT / "data" / "features" / "unzip_benign"),
        help="training benign feature CSV directory",
    )
    parser.add_argument(
        "--malicious-features",
        default=str(PROJECT_ROOT / "data" / "features" / "unzip_malicious"),
        help="training malicious feature CSV directory",
    )
    parser.add_argument("--device", default="cuda", choices=["cpu", "cuda"], help="TabPFN device")
    parser.add_argument("--random-state", type=int, default=42, help="prediction random seed")
    args = parser.parse_args()

    if args.watch:
        run_watch_mode(args)
        return

    run_name = args.run_name or time.strftime("%Y%m%d_%H%M%S")
    run_root = Path(args.work_dir).expanduser().resolve() / run_name
    dirs = {
        "run_root": run_root,
        "tarballs": run_root / "tarballs",
        "packages": run_root / "packages",
        "scriptAnalysis": run_root / "scriptAnalysis",
        "features": run_root / "features",
        "featurePositions": run_root / "featurePositions",
        "results": run_root / "results",
    }
    for d in dirs.values():
        d.mkdir(parents=True, exist_ok=True)

    specs = read_package_specs(args)
    records: list[DownloadRecord] = []
    if not specs and not args.skip_download:
        parser.error("provide --packages/--package-file, use --watch, or use --skip-download")

    if not args.skip_download:
        already_captured = {r.spec for r in records if r.status == "ok"}
        remaining_specs = [s for s in specs if s not in already_captured]
        if remaining_specs:
            records.extend(
                download_and_extract(
                    remaining_specs,
                    registry=args.registry,
                    tarball_dir=dirs["tarballs"],
                    packages_dir=dirs["packages"],
                    timeout=args.timeout,
                    force=args.force,
                )
            )
        write_manifest(dirs["run_root"] / "download_manifest.json", [asdict(r) for r in records])

    predictions_path = run_analysis_pipeline(args, dirs["packages"], dirs["run_root"])

    manifest = {
        "run_name": run_name,
        "work_dir": str(Path(args.work_dir).expanduser().resolve()),
        "run_root": str(run_root),
        "registry": args.registry,
        "package_specs": specs,
        "changes_feed": args.changes_feed,
        "changes_limit": args.changes_limit,
        "directories": {k: str(v) for k, v in dirs.items()},
        "download_records": [asdict(r) for r in records],
        "predictions_path": str(predictions_path) if predictions_path else None,
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
    }
    write_manifest(dirs["run_root"] / "scan_manifest.json", manifest)
    print(f"[OK] scan root: {run_root}")
    if predictions_path:
        print(f"[OK] predictions: {predictions_path}")


if __name__ == "__main__":
    main()
