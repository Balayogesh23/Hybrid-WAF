
import pandas as pd
import joblib

from pathlib import Path
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.tree import DecisionTreeClassifier
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report
)

# 1. Load the same datasets used by DistilBERT
train_df = pd.read_csv("transformer/data/train.csv")
test_df = pd.read_csv("transformer/data/test.csv")

X_train = train_df["text"].astype(str).tolist()
y_train = train_df["label"].tolist()

X_test = test_df["text"].astype(str).tolist()
y_test = test_df["label"].tolist()

print("Training samples:", len(X_train))
print("Testing samples:", len(X_test))

# 2. Convert text into TF-IDF features
vectorizer = TfidfVectorizer(
    analyzer="char",
    ngram_range=(2, 5)
)

X_train_vectorized = vectorizer.fit_transform(X_train)
X_test_vectorized = vectorizer.transform(X_test)

# 3. Train Decision Tree
model = DecisionTreeClassifier(
    max_depth=10,
    class_weight="balanced",
    random_state=42
)

model.fit(X_train_vectorized, y_train)

# 4. Predict test samples
y_pred = model.predict(X_test_vectorized)

# 5. Evaluate
print("\n===== TF-IDF + DECISION TREE RESULTS =====")

print("Accuracy:", accuracy_score(y_test, y_pred))
print("Precision:", precision_score(y_test, y_pred, zero_division=0))
print("Recall:", recall_score(y_test, y_pred, zero_division=0))
print("F1 Score:", f1_score(y_test, y_pred, zero_division=0))

print("\nConfusion Matrix:")
print(confusion_matrix(y_test, y_pred))

print("\nClassification Report:")
print(classification_report(
    y_test,
    y_pred,
    target_names=["Normal", "Malicious"],
    zero_division=0
))

# 6. Save separately without overwriting existing WAF models
output_dir = Path("transformer/tfidf_baseline")
output_dir.mkdir(parents=True, exist_ok=True)

joblib.dump(model, output_dir / "tfidf_model.pkl")
joblib.dump(vectorizer, output_dir / "tfidf_vectorizer.pkl")

print("\nBaseline model and vectorizer saved successfully.")
