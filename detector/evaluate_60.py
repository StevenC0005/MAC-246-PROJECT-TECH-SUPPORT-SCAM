
import csv
import json
from pathlib import Path

from detector.scam_detector import analyze_message


DATA_PATH = Path("data/evaluation_60_synthetic.csv")
OUTPUT_PATH = Path("results/evaluation_60_recalculated.json")


def safe_divide(numerator, denominator):
    if denominator == 0:
        return 0.0
    return numerator / denominator


def evaluate():
    tp = tn = fp = fn = 0
    errors = []

    with DATA_PATH.open(
        encoding="utf-8", newline=""
    ) as file:

        reader = csv.DictReader(file)

        for row in reader:
            message = row["message"]
            actual = int(row["label"])

            result = analyze_message(message)

            predicted = (
                1 if result["classification"] == "Suspicious"
                else 0
            )

            if actual == 1 and predicted == 1:
                tp += 1
            elif actual == 0 and predicted == 0:
                tn += 1
            elif actual == 0 and predicted == 1:
                fp += 1
            else:
                fn += 1

            if actual != predicted:
                errors.append({
                    "message": message,
                    "actual": actual,
                    "predicted": predicted,
                    "score": result["score"]
                })

    total = tp + tn + fp + fn

    accuracy = safe_divide(tp + tn, total)
    precision = safe_divide(tp, tp + fp)
    recall = safe_divide(tp, tp + fn)
    false_positive_rate = safe_divide(fp, fp + tn)
    f1 = safe_divide(
        2 * precision * recall,
        precision + recall
    )

    metrics = {
        "total_samples": total,
        "true_positives": tp,
        "true_negatives": tn,
        "false_positives": fp,
        "false_negatives": fn,
        "accuracy": accuracy,
        "precision": precision,
        "recall": recall,
        "false_positive_rate": false_positive_rate,
        "f1_score": f1,
        "misclassified_examples": errors
    }

    OUTPUT_PATH.parent.mkdir(
        parents=True, exist_ok=True
    )

    OUTPUT_PATH.write_text(
        json.dumps(metrics, indent=2),
        encoding="utf-8"
    )

    print("\nMAC246 DETECTION EVALUATION")
    print("------------------------------")
    print("Total samples:", total)
    print("True positives:", tp)
    print("True negatives:", tn)
    print("False positives:", fp)
    print("False negatives:", fn)
    print(f"Accuracy: {accuracy:.2%}")
    print(f"Precision: {precision:.2%}")
    print(f"Recall: {recall:.2%}")
    print(f"False positive rate: {false_positive_rate:.2%}")
    print(f"F1 score: {f1:.2%}")

    print("\nMisclassified examples:")
    for error in errors:
        print(
            f"Score {error['score']}: "
            f"{error['message']}"
        )

    print("\nSaved results to:", OUTPUT_PATH)


if __name__ == "__main__":
    evaluate()

