
from typing import Tuple, List
from pathlib import Path
import re
import urllib.parse
import html

import joblib
import torch

from transformers import AutoTokenizer, AutoModelForSequenceClassification

from flask import Flask, request, abort
from rule_engine import evaluate_rules


app = Flask(__name__)

# ==========================================
# 1. MODEL LOADING
# ==========================================

BASE_DIR = Path(__file__).resolve().parent

# Existing TF-IDF model
TFIDF_DIR = BASE_DIR / "transformer" / "runtime_tfidf"

model = joblib.load(TFIDF_DIR / "model.pkl")
vectorizer = joblib.load(TFIDF_DIR / "vectorizer.pkl")
# DistilBERT model
TRANSFORMER_DIR = BASE_DIR / "transformer" / "runtime_distilbert"

tokenizer = AutoTokenizer.from_pretrained(str(TRANSFORMER_DIR))

transformer_model = AutoModelForSequenceClassification.from_pretrained(
    str(TRANSFORMER_DIR)
)

# Select available device
if torch.backends.mps.is_available():
    device = torch.device("mps")
elif torch.cuda.is_available():
    device = torch.device("cuda")
else:
    device = torch.device("cpu")

transformer_model.to(device)
transformer_model.eval()

print("TF-IDF model loaded.")
print("DistilBERT model loaded.")
print("Using device:", device)


# ==========================================
# 2. CONFIGURATION
# ==========================================

UNCERTAINTY_LOW = 0.40
UNCERTAINTY_HIGH = 0.60

BLOCK_THRESHOLD = 8
ML_SCORE = 5


# ==========================================
# 3. REQUEST NORMALIZATION
# ==========================================

def normalize(text: str) -> str:

    if not text:
        return ""

    for _ in range(5):

        decoded = urllib.parse.unquote_plus(text)

        if decoded == text:
            break

        text = decoded

    text = html.unescape(text)

    text = re.sub(
        r"%u([0-9a-fA-F]{4})",
        lambda m: chr(int(m.group(1), 16)),
        text,
        flags=re.IGNORECASE
    )

    return text.lower()


# ==========================================
# 4. TF-IDF PREDICTION
# ==========================================

def ml_predict(payload: str) -> Tuple[int, List[str], float]:

    if not payload.strip():
        return 0, [], 0.0

    features = vectorizer.transform([payload])

    prediction = int(model.predict(features)[0])

    probabilities = model.predict_proba(features)[0]

    malicious_index = list(model.classes_).index(1)

    malicious_probability = float(
        probabilities[malicious_index]
    )

    feature_names = vectorizer.get_feature_names_out()

    indices = features.nonzero()[1]

    active_features = [
        feature_names[i] for i in indices
    ]

    reasons = active_features[:10]

    return prediction, reasons, malicious_probability


# ==========================================
# 5. DISTILBERT PREDICTION
# ==========================================

def transformer_predict(payload: str) -> int:

    if not payload.strip():
        return 0

    inputs = tokenizer(
        payload,
        return_tensors="pt",
        truncation=True,
        padding=True,
        max_length=128
    )

    inputs = {
        key: value.to(device)
        for key, value in inputs.items()
    }

    with torch.inference_mode():

        outputs = transformer_model(**inputs)

        probabilities = torch.softmax(
            outputs.logits,
            dim=1
        )

        prediction = int(
            torch.argmax(probabilities, dim=1).item()
        )

    return prediction


# ==========================================
# 6. COLLECT COMPLETE REQUEST DATA
# ==========================================

def collect_request_data():

    parts = []

    parts.append(request.path)

    parts.append(
        request.query_string.decode(errors="ignore")
    )

    parts.append(
        request.get_data(as_text=True) or ""
    )

    for key, value in request.headers.items():
        parts.append(f"{key}:{value}")

    for key, value in request.cookies.items():
        parts.append(f"{key}:{value}")

    return " ".join(parts)


# ==========================================
# 7. COLLECT ML INPUT
# ==========================================

def collect_ml_data():

    parts = []

    for key in request.args:

        values = request.args.getlist(key)

        for value in values:
            parts.append(value)

    body = request.get_data(as_text=True) or ""

    if body:
        parts.append(body)

    parts.append(request.path)
    parts.append(request.method)

    return " ".join(parts)


# ==========================================
# 8. HYBRID WAF MIDDLEWARE
# ==========================================

@app.before_request
def waf():

    raw_payload = collect_request_data()

    payload = normalize(raw_payload)

    # --------------------------------------
    # Layer 1: Rule Engine
    # --------------------------------------

    rule_score, rule_reasons = evaluate_rules(
        payload,
        raw_payload
    )

    # --------------------------------------
    # Layer 2: TF-IDF + Decision Tree
    # --------------------------------------

    ml_raw_payload = collect_ml_data()

    ml_payload = normalize(ml_raw_payload)

    ml_prediction, ml_reasons, ml_probability = ml_predict(
        ml_payload
    )

    final_prediction = ml_prediction

    all_reasons = rule_reasons.copy()

    print("\n[TF-IDF ANALYSIS]")
    print("Malicious probability:", round(ml_probability, 4))

    # --------------------------------------
    # Layer 3: Selective DistilBERT
    # --------------------------------------

    if (
    (rule_score > 0 and ml_prediction == 0)
    or
    (rule_score == 0 and ml_prediction == 1)
):

        print("\n[TRANSFORMER ACTIVATED]")
        print("Reason: TF-IDF prediction is uncertain.")

        transformer_prediction = transformer_predict(
            ml_payload
        )

        final_prediction = transformer_prediction

        if transformer_prediction == 1:
            all_reasons.append(
                "DistilBERT detected malicious payload"
            )
        else:
            all_reasons.append(
                "DistilBERT classified request as normal"
            )

    else:

        print("\n[TRANSFORMER SKIPPED]")
        print("Reason: TF-IDF confidence is outside uncertainty range.")

    # --------------------------------------
    # Layer 4: Hybrid Risk Calculation
    # --------------------------------------

    ml_score = ML_SCORE if final_prediction == 1 else 0

    if final_prediction == 1 and not any(
        "DistilBERT detected" in reason
        for reason in all_reasons
    ):
        all_reasons.append(
            "TF-IDF detected malicious payload"
        )

    total_score = rule_score + ml_score

    # --------------------------------------
    # Layer 5: Security Decision
    # --------------------------------------

    if total_score >= BLOCK_THRESHOLD:

        print("\n[BLOCKED REQUEST]")
        print("Risk Score:", total_score)
        print("Reasons:", all_reasons)

        abort(
            403,
            description="Request blocked due to security policy"
        )

    elif total_score > 0:

        print("\n[SUSPICIOUS REQUEST]")
        print("Risk Score:", total_score)
        print("Reasons:", all_reasons)

    else:

        print("\n[SAFE REQUEST]")


# ==========================================
# 9. FLASK ROUTES
# ==========================================

@app.route("/")
def home():
    return "Safe Request"


@app.route("/login", methods=["POST"])
def login():
    return "Login Success"


@app.route("/test", methods=["GET", "POST"])
def test():
    return "Test Passed"


# ==========================================
# 10. RUN APPLICATION
# ==========================================

if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5001,
        debug=True
    )
