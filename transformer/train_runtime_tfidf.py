
import pandas as pd
import joblib

from pathlib import Path

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.tree import DecisionTreeClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.svm import LinearSVC

from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    f1_score,
    accuracy_score
)

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"

# Save candidate separately.
MODEL_DIR = BASE_DIR / "runtime_tfidf_candidate"
MODEL_DIR.mkdir(exist_ok=True)

# Load training and validation datasets.
train_df = pd.read_csv(DATA_DIR / "runtime_train.csv")
val_df = pd.read_csv(DATA_DIR / "runtime_validation.csv")

X_train = train_df["text"].fillna("").astype(str)
y_train = train_df["label"].astype(int)

X_val = val_df["text"].fillna("").astype(str)
y_val = val_df["label"].astype(int)

# TF-IDF feature extraction.
vectorizer = TfidfVectorizer(
    analyzer="char",
    ngram_range=(2, 5),
    min_df=1
)

X_train_vec = vectorizer.fit_transform(X_train)
X_val_vec = vectorizer.transform(X_val)

print("\n===== DATASET SIZES =====")
print("Training:", len(X_train))
print("Validation:", len(X_val))

# Compare three classifiers.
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

validation_results = {}

print("\n===== VALIDATION MODEL COMPARISON =====")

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
    print(f"Accuracy: {accuracy:.4f}")
    print(f"Macro F1: {macro_f1:.4f}")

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

    validation_results[name] = {
        "model": model,
        "macro_f1": macro_f1
    }

# Select the model using validation macro F1.
best_name = max(
    validation_results,
    key=lambda name: validation_results[name]["macro_f1"]
)

best_model = validation_results[best_name]["model"]

print("\n===== SELECTED MODEL =====")
print("Model:", best_name)
print(
    "Validation Macro F1:",
    round(validation_results[best_name]["macro_f1"], 4)
)

# Save candidate model and vectorizer separately.
joblib.dump(best_model, MODEL_DIR / "model.pkl")
joblib.dump(vectorizer, MODEL_DIR / "vectorizer.pkl")

print("\nCandidate model saved successfully.")
print("Model directory:", MODEL_DIR)

