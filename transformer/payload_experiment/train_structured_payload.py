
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

BASE_DIR = Path(__file__).resolve().parents[2]
DATA_DIR = BASE_DIR / "transformer" / "payload_experiment" / "data"
MODEL_DIR = BASE_DIR / "transformer" / "payload_experiment" / "structured_model"

MODEL_DIR.mkdir(parents=True, exist_ok=True)

train = pd.read_csv(DATA_DIR / "payload_train.csv")
validation = pd.read_csv(DATA_DIR / "payload_validation.csv")
test = pd.read_csv(DATA_DIR / "payload_test.csv")

X_train = train["payload"].astype(str)
y_train = train["label"]

X_val = validation["payload"].astype(str)
y_val = validation["label"]

X_test = test["payload"].astype(str)
y_test = test["label"]

vectorizer = TfidfVectorizer(
    analyzer="char",
    ngram_range=(2, 5),
    sublinear_tf=True
)

X_train_vec = vectorizer.fit_transform(X_train)
X_val_vec = vectorizer.transform(X_val)

models = {
    "Logistic Regression": LogisticRegression(
        class_weight="balanced",
        max_iter=2000,
        random_state=42
    ),

    "Linear SVM": LinearSVC(
        class_weight="balanced",
        random_state=42
    ),

    "Decision Tree": DecisionTreeClassifier(
        class_weight="balanced",
        max_depth=10,
        random_state=42
    )
}

results = {}

print("\n===== STRUCTURED PAYLOAD MODEL COMPARISON =====")

for name, model in models.items():

    model.fit(X_train_vec, y_train)

    predictions = model.predict(X_val_vec)

    macro_f1 = f1_score(
        y_val,
        predictions,
        average="macro"
    )

    accuracy = accuracy_score(y_val, predictions)

    results[name] = {
        "model": model,
        "macro_f1": macro_f1,
        "accuracy": accuracy
    }

    print(f"\n{name}")
    print("Accuracy:", round(accuracy, 4))
    print("Macro F1:", round(macro_f1, 4))
    print(classification_report(
        y_val,
        predictions,
        target_names=["Normal", "Malicious"],
        zero_division=0
    ))
    print("Confusion Matrix:")
    print(confusion_matrix(y_val, predictions))


# Select using validation Macro F1 only.
best_name = max(
    results,
    key=lambda name: results[name]["macro_f1"]
)

best_model = results[best_name]["model"]

print("\n===== SELECTED MODEL =====")
print("Model:", best_name)
print("Validation Macro F1:", results[best_name]["macro_f1"])


# Save candidate artifacts separately.
joblib.dump(
    vectorizer,
    MODEL_DIR / "payload_vectorizer.pkl"
)

joblib.dump(
    best_model,
    MODEL_DIR / "payload_model.pkl"
)

with open(MODEL_DIR / "selected_model.txt", "w") as file:
    file.write(best_name)


# Evaluate the selected model once on held-out test data.
X_test_vec = vectorizer.transform(X_test)
test_predictions = best_model.predict(X_test_vec)

print("\n===== HELD-OUT TEST RESULTS =====")
print("Accuracy:", round(accuracy_score(y_test, test_predictions), 4))
print(
    "Macro F1:",
    round(f1_score(y_test, test_predictions, average="macro"), 4)
)

print(classification_report(
    y_test,
    test_predictions,
    target_names=["Normal", "Malicious"],
    zero_division=0
))

print("Confusion Matrix:")
print(confusion_matrix(y_test, test_predictions))

print("\nCandidate saved to:")
print(MODEL_DIR)

