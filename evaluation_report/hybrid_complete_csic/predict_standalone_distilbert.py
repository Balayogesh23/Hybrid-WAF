import csv
import json
import sys
from pathlib import Path

from sklearn.metrics import confusion_matrix


EVALUATION_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = EVALUATION_DIR.parents[1]
PREDICTIONS_PATH = (
    EVALUATION_DIR / "csic_common_holdout_predictions.csv"
)
SUMMARY_PATH = EVALUATION_DIR / "csic_common_holdout_summary.json"
OUTPUT_PATH = (
    EVALUATION_DIR / "csic_standalone_distilbert_predictions.csv"
)
sys.path.insert(0, str(PROJECT_ROOT))
sys.path.insert(0, str(EVALUATION_DIR))

import waf
from evaluate_hybrid_csic import load_common_holdout


def main():
    if OUTPUT_PATH.exists():
        raise FileExistsError(f"Refusing to overwrite {OUTPUT_PATH}")

    samples, _ = load_common_holdout()
    with PREDICTIONS_PATH.open(
        encoding="utf-8",
        newline="",
    ) as prediction_file:
        integrated_rows = list(csv.DictReader(prediction_file))

    if len(samples) != len(integrated_rows):
        raise ValueError("Integrated and standalone test sample counts differ")

    waf.transformer_predict("synthetic standalone warm-up")
    rows = []
    actual = []
    predictions = []
    for sample, integrated_row in zip(samples, integrated_rows):
        if int(integrated_row["source_csv_row"]) != sample["source_row"]:
            raise ValueError("Integrated and standalone sample order differs")
        prediction = int(waf.transformer_predict(sample["text"]))
        actual.append(sample["label"])
        predictions.append(prediction)
        rows.append({
            "source_csv_row": sample["source_row"],
            "actual_label": sample["label"],
            "distilbert_prediction": prediction,
        })

    matrix = confusion_matrix(actual, predictions, labels=[0, 1]).tolist()
    if matrix != json.loads(SUMMARY_PATH.read_text())[
        "component_results"
    ]["distilbert_standalone"][
        "confusion_matrix_actual_rows_predicted_columns"
    ]:
        raise AssertionError(
            "Standalone DistilBERT predictions differ from evaluated summary"
        )

    with OUTPUT_PATH.open("x", encoding="utf-8", newline="") as output_file:
        writer = csv.DictWriter(output_file, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)

    print({
        "samples": len(rows),
        "confusion_matrix": matrix,
        "prediction_file": str(OUTPUT_PATH),
        "validated_against_integrated_run_summary": True,
    })


if __name__ == "__main__":
    main()
