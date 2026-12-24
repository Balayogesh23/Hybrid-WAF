import joblib
import pandas as pd
import pickle
import torch
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

DATA_PATH = BASE_DIR / "data" / "unseen_test_balanced.csv"

MODEL_PATH = BASE_DIR / "runtime_tfidf" / "model.pkl"
VECTORIZER_PATH = BASE_DIR / "runtime_tfidf" / "vectorizer.pkl"

TRANSFORMER_PATH = BASE_DIR / "runtime_distilbert"
from pathlib import Path
from transformers import AutoTokenizer, AutoModelForSequenceClassification
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report
)

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"

# Load the unseen dataset
df = pd.read_csv(DATA_DIR / "unseen_test_balanced.csv")

texts = df["text"].astype(str).tolist()
labels = df["label"].astype(int).tolist()

print("Total unseen samples:", len(df))


def show_results(name, predictions):
    print(f"\n===== {name} RESULTS =====")

    print("Accuracy:", round(accuracy_score(labels, predictions), 4))
    print("Precision:", round(
        precision_score(labels, predictions, zero_division=0), 4
    ))
    print("Recall:", round(
        recall_score(labels, predictions, zero_division=0), 4
    ))
    print("F1 Score:", round(
        f1_score(labels, predictions, zero_division=0), 4
    ))

    print("\nConfusion Matrix:")
    print(confusion_matrix(labels, predictions))

    print("\nClassification Report:")
    print(classification_report(
        labels,
        predictions,
        target_names=["Normal", "Malicious"],
        zero_division=0
    ))

    print("\nCategory-wise accuracy:")
    for category in sorted(df["category"].unique()):
        mask = df["category"] == category
        category_labels = df.loc[mask, "label"].tolist()
        category_predictions = [
            predictions[i] for i in range(len(predictions)) if mask.iloc[i]
        ]

        print(
            f"{category}: "
            f"{accuracy_score(category_labels, category_predictions):.2%}"
        )


# ------------------------------------------------
# 1. Evaluate TF-IDF + Decision Tree
# ------------------------------------------------

print("\nLoading TF-IDF model...")

tfidf_model = joblib.load(MODEL_PATH)
vectorizer = joblib.load(VECTORIZER_PATH)

X = vectorizer.transform(texts)
tfidf_predictions = tfidf_model.predict(X).astype(int).tolist()

show_results("TF-IDF + DECISION TREE", tfidf_predictions)


# ------------------------------------------------
# 2. Evaluate DistilBERT
# ------------------------------------------------

print("\nLoading DistilBERT model...")

model_dir = BASE_DIR / "runtime_distilbert"

tokenizer = AutoTokenizer.from_pretrained(str(model_dir))
transformer_model = AutoModelForSequenceClassification.from_pretrained(
    str(model_dir)
)

device = torch.device(
    "mps" if torch.backends.mps.is_available()
    else "cuda" if torch.cuda.is_available()
    else "cpu"
)

transformer_model.to(device)
transformer_model.eval()

transformer_predictions = []

for start in range(0, len(texts), 8):
    batch_texts = texts[start:start + 8]

    inputs = tokenizer(
        batch_texts,
        padding=True,
        truncation=True,
        max_length=128,
        return_tensors="pt"
    )

    inputs = {key: value.to(device) for key, value in inputs.items()}

    with torch.no_grad():
        outputs = transformer_model(**inputs)
        predictions = torch.argmax(outputs.logits, dim=1)

    transformer_predictions.extend(predictions.cpu().tolist())

show_results("DISTILBERT TRANSFORMER", transformer_predictions)

print("\n===== EVALUATION COMPLETED =====")
