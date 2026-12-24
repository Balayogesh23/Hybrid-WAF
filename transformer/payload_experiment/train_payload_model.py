
import pandas as pd
import joblib

from pathlib import Path

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.tree import DecisionTreeClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.svm import LinearSVC

from sklearn.metrics import (
    accuracy_score,
    f1_score,
    classification_report,
    confusion_matrix
)

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"

OUTPUT_DIR = BASE_DIR / "payload_experiment"
OUTPUT_DIR.mkdir(exist_ok=True)

# Load existing splits without modifying them.
train_df = pd.read_csv(DATA_DIR / "runtime_train.csv")
val_df = pd.read_csv(DATA_DIR / "runtime_validation.csv")

# Payload-focused experiment:
# Remove the final path and HTTP method tokens.
def extract_payload(text):
    parts = str(text).split()

    if len(parts) < 3:
        return str(text)

    return " ".join(parts[:-2])

X_train = train_df["text"].apply(extract_payload)
y_train = train_df["label"].astype(int)

X_val = val_df["text"].apply(extract_payload)
y_val = val_df["label"].astype(int)

print("\n===== PAYLOAD-FOCUSED EXPERIMENT =====")
print("Training samples:", len(X_train))
print("Validation samples:", len(X_val))

print("\nSample transformed inputs:")
for text in X_train.head(10):
    print(repr(text))

# Character-level TF-IDF.
vectorizer = TfidfVectorizer(
    analyzer="char",
    ngram_range=(2, 5),
    min_df=1
)

X_train_vec = vectorizer.fit_transform(X_train)
X_val_vec = vectorizer.transform(X_val)

models = {
    "Decision Tree": DecisionTreeClassifier(
        max_depth=10,
        class_weight="balanced",
        random_state=42
    ),

    "Logistic Regression": LogisticRegression(
        class_weight="balanced",
        max_iter=2000,
        random_state=42
    ),

    "Linear SVM": LinearSVC(
        class_weight="balanced",
        random_state=42
    )
}

results = {}

print("\n===== VALIDATION COMPARISON =====")

for name, model in models.items():

    model.fit(X_train_vec, y_train)

    predictions = model.predict(X_val_vec)

    macro_f1 = f1_score(
        y_val,
        predictions,
        average="macro",
        zero_division=0
    )

    accuracy = accuracy_score(y_val, predictions)

    print(f"\n{name}")
    print("Accuracy:", round(accuracy, 4))
    print("Macro F1:", round(macro_f1, 4))

    print(classification_report(
        y_val,
        predictions,
        labels=[0, 1],
        target_names=["Normal", "Malicious"],
        zero_division=0
    ))

    print("Confusion Matrix:")
    print(confusion_matrix(
        y_val,
        predictions,
        labels=[0, 1]
    ))

    results[name] = {
        "model": model,
        "macro_f1": macro_f1
    }

# Select by validation macro F1.
best_name = max(
    results,
    key=lambda name: results[name]["macro_f1"]
)

best_model = results[best_name]["model"]

print("\n===== SELECTED PAYLOAD MODEL =====")
print("Model:", best_name)
print(
    "Macro F1:",
    round(results[best_name]["macro_f1"], 4)
)

# Save separately.
joblib.dump(best_model, OUTPUT_DIR / "model.pkl")
joblib.dump(vectorizer, OUTPUT_DIR / "vectorizer.pkl")

print("\nPayload experiment model saved to:")
print(OUTPUT_DIR)

