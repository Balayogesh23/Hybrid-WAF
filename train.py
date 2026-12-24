
import re
import urllib.parse
import joblib

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.tree import DecisionTreeClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report
)

from utils import load_all_data


def normalize(text):
    for _ in range(3):
        text = urllib.parse.unquote_plus(text)

    text = text.lower()

    text = re.sub(
        r"%u0*([0-9a-fA-F]{2})",
        lambda m: chr(int(m.group(1), 16)),
        text
    )

    return text


# 1. Load dataset
data = load_all_data()

texts = [normalize(payload) for payload, label in data]
labels = [label for payload, label in data]

print("Total samples:", len(texts))


# 2. Split dataset
X_train, X_test, y_train, y_test = train_test_split(
    texts,
    labels,
    test_size=0.30,
    random_state=42,
    stratify=labels
)

print("Training samples:", len(X_train))
print("Testing samples:", len(X_test))


# 3. Convert text into TF-IDF features
vectorizer = TfidfVectorizer(
    analyzer="char",
    ngram_range=(2, 5)
)

X_train_vectorized = vectorizer.fit_transform(X_train)
X_test_vectorized = vectorizer.transform(X_test)


# 4. Train Decision Tree
model = DecisionTreeClassifier(
    max_depth=10,
    class_weight="balanced",
    random_state=42
)

model.fit(X_train_vectorized, y_train)


# 5. Evaluate model
y_pred = model.predict(X_test_vectorized)

print("\n===== MODEL EVALUATION =====")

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


# 6. Save model and vectorizer
joblib.dump(model, "waf_model.pkl")
joblib.dump(vectorizer, "vectorizer.pkl")

print("\nModel and vectorizer saved successfully.")
