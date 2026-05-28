from __future__ import annotations

import csv
import os
from pathlib import Path

import numpy as np

os.environ.setdefault("MPLCONFIGDIR", "/tmp/matplotlib")

try:
    import matplotlib.pyplot as plt
except ModuleNotFoundError:
    plt = None


ROOT = Path(__file__).resolve().parents[2]
FEATURE_ROOT = ROOT / "data" / "features"
BENIGN_DIR = FEATURE_ROOT / "unzip_benign"
MALICIOUS_DIR = FEATURE_ROOT / "unzip_malicious"
RESULT_DIR = ROOT / "src" / "classify" / "results" / "package_json_distribution"
FIGURE_DIR = ROOT / "paper" / "figure"

BOOLEAN_FEATURES = [
    "hasMaliciousScript",
    "hasInstallScript",
    "potentialTyposquattingPacName",
]
BOOLEAN_LABELS = [
    "hasSuspiciousPackageJson",
    "hasInstallScript",
    "potentialTyposquattingPacName",
]
RISK_FEATURE = "packageJSONRiskScore"


def parse_value(value: str) -> object:
    value = value.strip()
    lower = value.lower()
    if lower == "true":
        return True
    if lower == "false":
        return False
    try:
        return int(value)
    except ValueError:
        return value


def read_feature_file(path: Path) -> dict[str, object]:
    features: dict[str, object] = {}
    with path.open(newline="", encoding="utf-8") as f:
        reader = csv.reader(f)
        for row in reader:
            if len(row) < 2:
                continue
            features[row[0]] = parse_value(row[1])
    return features


def load_dataset(directory: Path) -> list[dict[str, object]]:
    return [read_feature_file(path) for path in sorted(directory.glob("*.csv"))]


def positive_rate(samples: list[dict[str, object]], feature: str) -> float:
    if not samples:
        return 0.0
    return sum(1 for sample in samples if sample.get(feature) is True) / len(samples)


def risk_score_distribution(samples: list[dict[str, object]]) -> list[float]:
    counts = [0] * 11
    for sample in samples:
        value = sample.get(RISK_FEATURE, 0)
        try:
            score = int(value)
        except (TypeError, ValueError):
            score = 0
        if 0 <= score <= 10:
            counts[score] += 1
    total = len(samples)
    return [count / total if total else 0.0 for count in counts]


def write_boolean_stats(benign: list[dict[str, object]], malicious: list[dict[str, object]]) -> None:
    path = RESULT_DIR / "package_json_boolean_positive_rates.csv"
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["feature", "benign_positive_rate", "malicious_positive_rate"])
        for feature, label in zip(BOOLEAN_FEATURES, BOOLEAN_LABELS):
            writer.writerow([label, positive_rate(benign, feature), positive_rate(malicious, feature)])


def write_risk_stats(benign: list[dict[str, object]], malicious: list[dict[str, object]]) -> None:
    path = RESULT_DIR / "package_json_risk_score_distribution.csv"
    benign_dist = risk_score_distribution(benign)
    malicious_dist = risk_score_distribution(malicious)
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["score", "benign_ratio", "malicious_ratio"])
        for score in range(11):
            writer.writerow([score, benign_dist[score], malicious_dist[score]])


def plot_boolean_rates(benign: list[dict[str, object]], malicious: list[dict[str, object]]) -> None:
    benign_rates = [positive_rate(benign, feature) for feature in BOOLEAN_FEATURES]
    malicious_rates = [positive_rate(malicious, feature) for feature in BOOLEAN_FEATURES]

    if plt is None:
        write_grouped_bar_svg(
            FIGURE_DIR / "package_json_boolean_positive_rates.svg",
            BOOLEAN_LABELS,
            benign_rates,
            malicious_rates,
            "Positive rate",
        )
        return

    x = np.arange(len(BOOLEAN_LABELS))
    width = 0.36

    plt.figure(figsize=(7.0, 4.2))
    plt.bar(x - width / 2, benign_rates, width, label="Benign", color="#4C78A8")
    plt.bar(x + width / 2, malicious_rates, width, label="Malicious", color="#F58518")
    plt.xticks(x, BOOLEAN_LABELS, rotation=18, ha="right", fontsize=13)
    plt.yticks(fontsize=13)
    plt.ylabel("Positive rate", fontsize=14)
    plt.ylim(0, 1.0)
    plt.grid(axis="y", linestyle="--", alpha=0.35)
    plt.legend(frameon=False, fontsize=13)
    plt.tight_layout()
    plt.savefig(FIGURE_DIR / "package_json_boolean_positive_rates.png", dpi=300)
    plt.savefig(FIGURE_DIR / "package_json_boolean_positive_rates.pdf")
    plt.close()


def plot_risk_distribution(benign: list[dict[str, object]], malicious: list[dict[str, object]]) -> None:
    benign_dist = risk_score_distribution(benign)
    malicious_dist = risk_score_distribution(malicious)

    if plt is None:
        write_grouped_bar_svg(
            FIGURE_DIR / "package_json_risk_score_distribution.svg",
            [str(score) for score in range(11)],
            benign_dist,
            malicious_dist,
            "Sample ratio",
            xlabel="packageJSONRiskScore",
        )
        return

    x = np.arange(11)
    width = 0.38

    plt.figure(figsize=(7.0, 4.2))
    plt.bar(x - width / 2, benign_dist, width, label="Benign", color="#4C78A8")
    plt.bar(x + width / 2, malicious_dist, width, label="Malicious", color="#F58518")
    plt.xticks(x, [str(score) for score in range(11)], fontsize=13)
    plt.yticks(fontsize=13)
    plt.xlabel("packageJSONRiskScore", fontsize=14)
    plt.ylabel("Sample ratio", fontsize=14)
    plt.ylim(0, 1.0)
    plt.grid(axis="y", linestyle="--", alpha=0.35)
    plt.legend(frameon=False, fontsize=13)
    plt.tight_layout()
    plt.savefig(FIGURE_DIR / "package_json_risk_score_distribution.png", dpi=300)
    plt.savefig(FIGURE_DIR / "package_json_risk_score_distribution.pdf")
    plt.close()


def write_grouped_bar_svg(
    path: Path,
    labels: list[str],
    benign_values: list[float],
    malicious_values: list[float],
    ylabel: str,
    xlabel: str | None = None,
) -> None:
    width = 760
    height = 430
    left = 72
    right = 24
    top = 30
    bottom = 108 if max(len(label) for label in labels) > 3 else 72
    chart_w = width - left - right
    chart_h = height - top - bottom
    group_w = chart_w / len(labels)
    bar_w = min(24, group_w * 0.28)
    max_y = 1.0

    def x_pos(i: int, offset: float) -> float:
        return left + group_w * i + group_w / 2 + offset

    def y_pos(value: float) -> float:
        return top + chart_h * (1 - value / max_y)

    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        '<rect width="100%" height="100%" fill="white"/>',
        '<style>text{font-family:Arial,Helvetica,sans-serif;font-size:13px;fill:#222}.axis{stroke:#333;stroke-width:1}.grid{stroke:#ddd;stroke-width:1;stroke-dasharray:4 4}.legend{font-size:13px}.label{font-size:12px}</style>',
    ]

    for tick in np.linspace(0, 1.0, 6):
        y = y_pos(float(tick))
        parts.append(f'<line class="grid" x1="{left}" y1="{y:.2f}" x2="{left + chart_w}" y2="{y:.2f}"/>')
        parts.append(f'<text class="label" x="{left - 10}" y="{y + 4:.2f}" text-anchor="end">{tick:.1f}</text>')

    parts.append(f'<line class="axis" x1="{left}" y1="{top + chart_h}" x2="{left + chart_w}" y2="{top + chart_h}"/>')
    parts.append(f'<line class="axis" x1="{left}" y1="{top}" x2="{left}" y2="{top + chart_h}"/>')

    for i, (label, benign, malicious) in enumerate(zip(labels, benign_values, malicious_values)):
        bx = x_pos(i, -bar_w / 1.8)
        mx = x_pos(i, bar_w / 1.8)
        by = y_pos(benign)
        my = y_pos(malicious)
        parts.append(f'<rect x="{bx - bar_w / 2:.2f}" y="{by:.2f}" width="{bar_w:.2f}" height="{top + chart_h - by:.2f}" fill="#4C78A8"/>')
        parts.append(f'<rect x="{mx - bar_w / 2:.2f}" y="{my:.2f}" width="{bar_w:.2f}" height="{top + chart_h - my:.2f}" fill="#F58518"/>')
        rotation = -18 if bottom > 72 else 0
        if rotation:
            lx = left + group_w * i + group_w / 2
            ly = top + chart_h + 24
            parts.append(f'<text class="label" transform="translate({lx:.2f},{ly:.2f}) rotate({rotation})" text-anchor="end">{label}</text>')
        else:
            parts.append(f'<text class="label" x="{left + group_w * i + group_w / 2:.2f}" y="{top + chart_h + 26}" text-anchor="middle">{label}</text>')

    parts.append(f'<text transform="translate(18,{top + chart_h / 2:.2f}) rotate(-90)" text-anchor="middle">{ylabel}</text>')
    if xlabel:
        parts.append(f'<text x="{left + chart_w / 2:.2f}" y="{height - 20}" text-anchor="middle">{xlabel}</text>')

    legend_x = left + chart_w - 170
    parts.append(f'<rect x="{legend_x}" y="20" width="14" height="14" fill="#4C78A8"/><text class="legend" x="{legend_x + 20}" y="32">Benign</text>')
    parts.append(f'<rect x="{legend_x + 86}" y="20" width="14" height="14" fill="#F58518"/><text class="legend" x="{legend_x + 106}" y="32">Malicious</text>')
    parts.append("</svg>")
    path.write_text("\n".join(parts), encoding="utf-8")


def main() -> None:
    RESULT_DIR.mkdir(parents=True, exist_ok=True)
    FIGURE_DIR.mkdir(parents=True, exist_ok=True)

    benign = load_dataset(BENIGN_DIR)
    malicious = load_dataset(MALICIOUS_DIR)

    write_boolean_stats(benign, malicious)
    write_risk_stats(benign, malicious)
    plot_boolean_rates(benign, malicious)
    plot_risk_distribution(benign, malicious)

    print(f"benign samples: {len(benign)}")
    print(f"malicious samples: {len(malicious)}")
    print(f"wrote results to {RESULT_DIR}")
    print(f"wrote figures to {FIGURE_DIR}")


if __name__ == "__main__":
    main()
