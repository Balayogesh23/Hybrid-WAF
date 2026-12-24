
import pandas as pd
import torch

from pathlib import Path
from torch.utils.data import DataLoader, TensorDataset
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
MODEL_DIR = BASE_DIR / "runtime_distilbert"

device = torch.device(
    "mps" if torch.backends.mps.is_available()
    else "cpu"
)

print("Using device:", device)

# Load test dataset
test_df = pd.read_csv(DATA_DIR / "runtime_test.csv")

texts = test_df["text"].tolist()
actual_labels = test_df["label"].tolist()

# Load trained model and tokenizer
tokenizer = AutoTokenizer.from_pretrained(MODEL_DIR)

model = AutoModelForSequenceClassification.from_pretrained(
    MODEL_DIR
)

model.to(device)
model.eval()

# Tokenize test samples
encoded = tokenizer(
    texts,
    truncation=True,
    padding="max_length",
    max_length=128,
    return_tensors="pt"
)

dataset = TensorDataset(
    encoded["input_ids"],
    encoded["attention_mask"]
)

loader = DataLoader(dataset, batch_size=8)

predictions = []

# Make predictions
with torch.no_grad():
    for input_ids, attention_mask in loader:

        input_ids = input_ids.to(device)
        attention_mask = attention_mask.to(device)

        outputs = model(
            input_ids=input_ids,
            attention_mask=attention_mask
        )

        batch_predictions = torch.argmax(
            outputs.logits,
            dim=1
        )

        predictions.extend(
            batch_predictions.cpu().tolist()
        )

# Calculate metrics
print("\n===== DISTILBERT TEST RESULTS =====")

print("Accuracy:", accuracy_score(actual_labels, predictions))
print("Precision:", precision_score(actual_labels, predictions))
print("Recall:", recall_score(actual_labels, predictions))
print("F1 Score:", f1_score(actual_labels, predictions))

print("\nConfusion Matrix:")
print(confusion_matrix(actual_labels, predictions))

print("\nClassification Report:")
print(
    classification_report(
        actual_labels,
        predictions,
        target_names=["Normal", "Malicious"]
    )
)

print("\nEvaluation completed.")
