from __future__ import annotations

import argparse
import json
import re
import shutil
from pathlib import Path
from typing import Any


SUSPICIOUS_SCOPES = {
    "crabas0npm",
    "diahkomalasarinpm",
    "ffras4vnpm",
    "f1stnpm",
}

DEFAULT_TEST_SCRIPT = 'echo "Error: no test specified" && exit 1'
RANDOM_WORD_RE = re.compile(r"^[a-z]+(?:-[a-z]+){3,}$")


def package_json_path_for(package_dir: Path) -> Path | None:
    package_json = package_dir / "package" / "package.json"
    if not package_json.is_file():
        package_json = package_dir / "package.json"
    if not package_json.is_file():
        return None
    return package_json


def load_package_json(package_dir: Path) -> dict[str, Any] | None:
    package_json = package_json_path_for(package_dir)
    if package_json is None:
        return None
    try:
        return json.loads(package_json.read_text(encoding="utf-8"))
    except Exception:
        return None


def load_package_identity(package_dir: Path) -> tuple[str | None, str | None]:
    data = load_package_json(package_dir)
    if data is None:
        return None, None
    name = data.get("name")
    version = data.get("version")
    return str(name).strip() if name else None, str(version).strip() if version else None


def split_scope_and_short_name(name: str | None) -> tuple[str | None, str | None]:
    if not name:
        return None, None
    if name.startswith("@") and "/" in name:
        scope, short = name[1:].split("/", 1)
        return scope.lower(), short.lower()
    return None, name.lower()


def directory_key(package_dir: Path) -> str:
    return package_dir.name.lower()


def collect_keys(dataset_dir: Path) -> tuple[set[str], set[tuple[str, str]]]:
    dir_keys: set[str] = set()
    package_keys: set[tuple[str, str]] = set()
    for child in sorted(dataset_dir.iterdir()):
        if not child.is_dir():
            continue
        dir_keys.add(directory_key(child))
        name, version = load_package_identity(child)
        if name and version:
            package_keys.add((name.lower(), version))
    return dir_keys, package_keys


def collect_names(dataset_dir: Path) -> set[str]:
    names: set[str] = set()
    for child in sorted(dataset_dir.iterdir()):
        if not child.is_dir():
            continue
        name, _version = load_package_identity(child)
        if name:
            names.add(name.lower())
    return names


def text_len(value: Any) -> int:
    if isinstance(value, str):
        return len(value.strip())
    if isinstance(value, dict):
        return len(json.dumps(value, ensure_ascii=False))
    return 0


def has_readme(package_dir: Path) -> bool:
    roots = [package_dir, package_dir / "package"]
    for root in roots:
        if not root.is_dir():
            continue
        for child in root.iterdir():
            if child.is_file() and child.name.lower().startswith("readme"):
                try:
                    return len(child.read_text(encoding="utf-8", errors="ignore").strip()) >= 80
                except Exception:
                    return True
    return False


def dependency_scope_stats(data: dict[str, Any]) -> tuple[int, int, str | None]:
    deps: dict[str, Any] = {}
    for key in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        raw = data.get(key)
        if isinstance(raw, dict):
            deps.update(raw)
    scope_counts: dict[str, int] = {}
    for dep in deps:
        scope, _short = split_scope_and_short_name(dep)
        if scope:
            scope_counts[scope] = scope_counts.get(scope, 0) + 1
    if not scope_counts:
        return len(deps), 0, None
    top_scope, top_count = max(scope_counts.items(), key=lambda item: item[1])
    return len(deps), top_count, top_scope


def clean_benign_rejection_reasons(package_dir: Path, data: dict[str, Any] | None) -> list[str]:
    if data is None:
        return ["missing_or_invalid_package_json"]

    reasons: list[str] = []
    name = str(data.get("name") or "").strip()
    version = str(data.get("version") or "").strip()
    scope, short_name = split_scope_and_short_name(name)

    if scope in SUSPICIOUS_SCOPES:
        reasons.append("known_suspicious_scope")

    if short_name and RANDOM_WORD_RE.match(short_name):
        reasons.append("random_multiword_package_name")

    desc_len = text_len(data.get("description"))
    author_len = text_len(data.get("author"))
    repo_len = text_len(data.get("repository"))
    readme_present = has_readme(package_dir)
    scripts = data.get("scripts") if isinstance(data.get("scripts"), dict) else {}
    only_default_test = (
        isinstance(scripts, dict)
        and set(scripts.keys()) == {"test"}
        and str(scripts.get("test", "")).strip() == DEFAULT_TEST_SCRIPT
    )

    dep_count, top_scope_count, top_scope = dependency_scope_stats(data)
    same_scope_dependency_farm = (
        bool(scope)
        and top_scope == scope
        and top_scope_count >= 5
        and top_scope_count / max(dep_count, 1) >= 0.6
    )
    if same_scope_dependency_farm:
        reasons.append("same_scope_dependency_farm")

    sparse_metadata = desc_len == 0 and author_len == 0 and not readme_present
    if sparse_metadata:
        reasons.append("sparse_metadata")

    if version == "1.0.0" and only_default_test and (sparse_metadata or same_scope_dependency_farm):
        reasons.append("single_version_default_template")

    if repo_len == 0 and desc_len == 0 and not readme_present:
        reasons.append("no_repository_description_or_readme")

    return reasons


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Deduplicate a self-collected benign npm dataset against MalnpmDB benign packages.",
    )
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--reference", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument(
        "--max-count",
        type=int,
        default=None,
        help="Keep at most this many unique packages after deduplication.",
    )
    parser.add_argument(
        "--prefer-new-names",
        action="store_true",
        help=(
            "When --max-count is set, first keep packages whose package name does not "
            "appear in the reference dataset. Exact name+version duplicates are always removed."
        ),
    )
    parser.add_argument(
        "--clean-benign",
        action="store_true",
        help="Apply conservative filters for suspicious package farms and sparse random 1.0.0 packages.",
    )
    parser.add_argument(
        "--replace",
        action="store_true",
        help="Remove output directory before copying unique packages.",
    )
    args = parser.parse_args()

    source = args.source.resolve()
    reference = args.reference.resolve()
    output = args.output.resolve()
    manifest_path = args.manifest.resolve()

    if not source.is_dir():
        raise FileNotFoundError(f"source not found: {source}")
    if not reference.is_dir():
        raise FileNotFoundError(f"reference not found: {reference}")

    if output.exists() and args.replace:
        shutil.rmtree(output)
    output.mkdir(parents=True, exist_ok=True)
    manifest_path.parent.mkdir(parents=True, exist_ok=True)

    _ref_dir_keys, ref_package_keys = collect_keys(reference)
    ref_names = collect_names(reference)

    candidates: list[tuple[bool, Path, dict[str, Any]]] = []
    duplicates: list[dict[str, Any]] = []
    rejected_by_cleaning: list[dict[str, Any]] = []
    missing_package_json: list[str] = []

    for child in sorted(source.iterdir()):
        if not child.is_dir():
            continue
        data = load_package_json(child)
        name, version = load_package_identity(child)
        package_key = (name.lower(), version) if name and version else None
        duplicate_by_package = package_key in ref_package_keys if package_key else False
        same_name_as_reference = name.lower() in ref_names if name else False
        clean_rejection_reasons = clean_benign_rejection_reasons(child, data) if args.clean_benign else []

        record = {
            "source_dir": str(child),
            "package_dir_name": child.name,
            "package_name": name,
            "package_version": version,
            "duplicate_by_package_json": duplicate_by_package,
            "same_package_name_as_reference": same_name_as_reference,
            "clean_rejection_reasons": clean_rejection_reasons,
        }

        if not name or not version:
            missing_package_json.append(child.name)

        if duplicate_by_package:
            duplicates.append(record)
            continue

        if clean_rejection_reasons:
            rejected_by_cleaning.append(record)
            continue

        candidates.append((same_name_as_reference, child, record))

    if args.max_count is not None and args.max_count >= 0:
        if args.prefer_new_names:
            candidates.sort(key=lambda item: (item[0], item[1].name.lower()))
        else:
            candidates.sort(key=lambda item: item[1].name.lower())
        selected = candidates[: args.max_count]
        skipped_by_cap = candidates[args.max_count :]
    else:
        candidates.sort(key=lambda item: item[1].name.lower())
        selected = candidates
        skipped_by_cap = []

    copied: list[dict[str, Any]] = []
    for _same_name, child, record in selected:
        dest = output / child.name
        if dest.exists():
            shutil.rmtree(dest)
        shutil.copytree(child, dest, symlinks=True)
        record["output_dir"] = str(dest)
        copied.append(record)

    manifest = {
        "source": str(source),
        "reference": str(reference),
        "output": str(output),
        "source_count": len([p for p in source.iterdir() if p.is_dir()]),
        "reference_count": len([p for p in reference.iterdir() if p.is_dir()]),
        "copied_unique_count": len(copied),
        "candidate_unique_count": len(candidates),
        "skipped_by_max_count": len(skipped_by_cap),
        "max_count": args.max_count,
        "prefer_new_names": args.prefer_new_names,
        "clean_benign": args.clean_benign,
        "duplicate_count": len(duplicates),
        "rejected_by_cleaning_count": len(rejected_by_cleaning),
        "missing_package_json_or_identity_count": len(missing_package_json),
        "duplicates": duplicates,
        "rejected_by_cleaning": rejected_by_cleaning,
        "copied": copied,
        "skipped_by_max_count_records": [record for _same_name, _child, record in skipped_by_cap],
        "missing_package_json_or_identity": missing_package_json,
    }
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")

    print(f"source_count={manifest['source_count']}")
    print(f"reference_count={manifest['reference_count']}")
    print(f"candidate_unique_count={manifest['candidate_unique_count']}")
    print(f"copied_unique_count={manifest['copied_unique_count']}")
    print(f"skipped_by_max_count={manifest['skipped_by_max_count']}")
    print(f"duplicate_count={manifest['duplicate_count']}")
    print(f"rejected_by_cleaning_count={manifest['rejected_by_cleaning_count']}")
    print(f"missing_package_json_or_identity_count={manifest['missing_package_json_or_identity_count']}")
    print(f"output={output}")
    print(f"manifest={manifest_path}")


if __name__ == "__main__":
    main()
