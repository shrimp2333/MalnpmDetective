from __future__ import annotations

import argparse
import json
from pathlib import Path

from deduplicate_external_benign import (
    clean_benign_rejection_reasons,
    dependency_scope_stats,
    load_package_json,
    split_scope_and_short_name,
)


def main() -> None:
    parser = argparse.ArgumentParser(description="Check external benign dataset quality after cleaning.")
    parser.add_argument("--dataset", required=True, type=Path)
    parser.add_argument("--output-json", required=True, type=Path)
    args = parser.parse_args()

    dataset = args.dataset.resolve()
    packages = [p for p in sorted(dataset.iterdir()) if p.is_dir()]
    residual_rejections = []
    version_counts: dict[str, int] = {}
    scope_counts: dict[str, int] = {}
    dependency_farm_like = []
    sparse_metadata = []

    for package_dir in packages:
        data = load_package_json(package_dir)
        reasons = clean_benign_rejection_reasons(package_dir, data)
        if reasons:
            residual_rejections.append({"package": package_dir.name, "reasons": reasons})
        if not data:
            continue
        version = str(data.get("version") or "")
        version_counts[version] = version_counts.get(version, 0) + 1
        scope, _short = split_scope_and_short_name(str(data.get("name") or ""))
        if scope:
            scope_counts[scope] = scope_counts.get(scope, 0) + 1
        dep_count, top_scope_count, top_scope = dependency_scope_stats(data)
        if dep_count >= 5 and top_scope and top_scope_count / max(dep_count, 1) >= 0.6:
            dependency_farm_like.append({
                "package": package_dir.name,
                "dependency_count": dep_count,
                "top_scope": top_scope,
                "top_scope_count": top_scope_count,
            })
        desc = str(data.get("description") or "").strip()
        author = data.get("author")
        repo = data.get("repository")
        if not desc and not author and not repo:
            sparse_metadata.append(package_dir.name)

    report = {
        "dataset": str(dataset),
        "sample_count": len(packages),
        "residual_cleaning_rule_hits": len(residual_rejections),
        "residual_rejections": residual_rejections[:200],
        "top_versions": sorted(version_counts.items(), key=lambda item: (-item[1], item[0]))[:20],
        "top_scopes": sorted(scope_counts.items(), key=lambda item: (-item[1], item[0]))[:20],
        "dependency_farm_like_count": len(dependency_farm_like),
        "dependency_farm_like": dependency_farm_like[:100],
        "sparse_metadata_count": len(sparse_metadata),
        "sparse_metadata": sparse_metadata[:100],
    }

    args.output_json.parent.mkdir(parents=True, exist_ok=True)
    args.output_json.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({
        "sample_count": report["sample_count"],
        "residual_cleaning_rule_hits": report["residual_cleaning_rule_hits"],
        "dependency_farm_like_count": report["dependency_farm_like_count"],
        "sparse_metadata_count": report["sparse_metadata_count"],
        "top_versions": report["top_versions"][:5],
        "top_scopes": report["top_scopes"][:5],
    }, ensure_ascii=False, indent=2))
    print(f"report={args.output_json.resolve()}")


if __name__ == "__main__":
    main()
