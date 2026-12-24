
import pandas as pd
import torch

from datasets import Dataset
from transformers import AutoTokenizer, AutoModelForSequenceClassification
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report
)

MODEL_PATH = "transformer/trained_model"
TEST_PATH = "transformer/data/test.csv"

device = torch.device("mps" if torch.backends.mps.is_available() else "cpu")
print("Using device:", device)

# Load test data
df = pd.read_csv(TEST_PATH)

dataset = Dataset.from_pandas(
    df[["text", "label"]],
    preserve_index=False
)

# Load trained model and tokenizer
tokenizer = AutoTokenizer.from_pretrained(MODEL_PATH)
model = AutoModelForSequenceClassification.from_pretrained(MODEL_PATH)
model.to(device)
model.eval()

# Tokenize test data
def tokenize_data(examples):
    return tokenizer(
        examples["text"],
        truncation=True,
        padding="max_length",
        max_length=128
    )

dataset = dataset.map(tokenize_data, batched=True)

# Predict
predictions = []

for i in range(len(dataset)):
    inputs = tokenizer(
        dataset[i]["text"],
        return_tensors="pt",
        truncation=True,
        padding="max_length",
        max_length=128
    )

    inputs = {key: value.to(device) for key, value in inputs.items()}

    with torch.no_grad():
        outputs = model(**inputs)

    prediction = torch.argmax(outputs.logits, dim=1).item()
    predictions.append(prediction)

actual = df["label"].tolist()

# Calculate metrics
print("\n===== TRANSFORMER TEST RESULTS =====")

print("Accuracy:", accuracy_score(actual, predictions))
print("Precision:", precision_score(actual, predictions, zero_division=0))
print("Recall:", recall_score(actual, predictions, zero_division=0))
print("F1 Score:", f1_score(actual, predictions, zero_division=0))

print("\nConfusion Matrix:")
print(confusion_matrix(actual, predictions))

print("\nClassification Report:")
print(classification_report(
    actual,
    predictions,
    target_names=["Normal", "Malicious"],
    zero_division=0
))
