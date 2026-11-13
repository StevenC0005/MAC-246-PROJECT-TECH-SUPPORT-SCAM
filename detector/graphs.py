
import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt


RESULTS = Path("results/detector_metrics.json")
CHART = Path("results/detector_chart.png")


def create_chart():
    metrics = json.loads(
        RESULTS.read_text(encoding="utf-8")
    )

    labels = [
        "True Positive",
        "True Negative",
        "False Positive",
        "False Negative"
    ]

    values = [
        metrics["true_positives"],
        metrics["true_negatives"],
        metrics["false_positives"],
        metrics["false_negatives"]
    ]

    fig, ax = plt.subplots(figsize=(9, 5))

    bars = ax.bar(labels, values)

    for bar, value in zip(bars, values):
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            value + 0.1,
            str(value),
            ha="center"
        )

    ax.set_title("MAC246 Scam Detector Evaluation")
    ax.set_ylabel("Number of Messages")
    ax.set_ylim(0, max(values + [1]) * 1.2)

    fig.tight_layout()
    fig.savefig(CHART, dpi=150)
    plt.close(fig)

    print("Graph saved to:", CHART)


if __name__ == "__main__":
    create_chart()
