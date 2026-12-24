
from typing import Tuple, List
from pathlib import Path
from datetime import datetime
import json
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
# 1. PROJECT PATHS
# ==========================================

BASE_DIR = Path(__file__).resolve().parent

LOG_FILE = BASE_DIR / "waf_logs.jsonl"

# ==========================================
# 2. MODEL LOADING
# ==========================================

SVM_DIR = (
    BASE_DIR / "transformer" / "payload_experiment"
    / "structured_model"
)

model = joblib.load(SVM_DIR / "payload_model.pkl")
vectorizer = joblib.load(SVM_DIR / "payload_vectorizer.pkl")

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

print("Payload-focused Linear SVM loaded.")
print("DistilBERT model loaded.")
print("Using device:", device)


# ==========================================
# 3. CONFIGURATION
# ==========================================

BLOCK_THRESHOLD = 8
ML_SCORE = 5


# ==========================================
# 4. REQUEST LOGGING
# ==========================================

def save_waf_log(
    method,
    path,
    rule_score,
    ml_score,
    total_score,
    reasons,
    action
):

    log = {
        "timestamp": datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        ),

        "method": method,

        "path": path,

        "rule_score": rule_score,

        "ml_score": ml_score,

        "risk_score": total_score,

        "reasons": reasons,

        "action": action
    }

    with open(LOG_FILE, "a", encoding="utf-8") as file:

        file.write(
            json.dumps(log) + "\n"
        )


# ==========================================
# 5. REQUEST NORMALIZATION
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
# 6. SVM PAYLOAD EXTRACTION
# ==========================================

def collect_payload_only():

    parts = []

    for key, value in request.args.items(multi=True):
        parts.append(f"{key}={value}")

    body = request.get_data(as_text=True) or ""

    if body:
        parts.append(body)

    payload = " ".join(parts)

    payload = urllib.parse.unquote_plus(payload)

    return payload.lower()


# ==========================================
# 7. LINEAR SVM PREDICTION
# ==========================================

def ml_predict(payload: str) -> Tuple[int, List[str], float]:

    if not payload.strip():
        return 0, [], 0.0

    features = vectorizer.transform([payload])

    prediction = int(model.predict(features)[0])

    decision_score = float(
        model.decision_function(features)[0]
    )

    feature_names = vectorizer.get_feature_names_out()

    indices = features.nonzero()[1]

    active_features = [
        feature_names[i] for i in indices
    ]

    reasons = active_features[:10]

    return prediction, reasons, decision_score


# ==========================================
# 8. DISTILBERT PREDICTION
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
# 9. COLLECT COMPLETE REQUEST DATA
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
# 10. COLLECT DISTILBERT INPUT
# ==========================================

def collect_transformer_data():

    parts = []

    for key, value in request.args.items(multi=True):
        parts.append(f"{key}={value}")

    body = request.get_data(as_text=True) or ""

    if body:
        parts.append(body)

    parts.append(request.path)
    parts.append(request.method)

    return " ".join(parts)


# ==========================================
# 11. HYBRID WAF MIDDLEWARE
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
    # Layer 2: Linear SVM
    # --------------------------------------

    svm_raw_payload = collect_payload_only()

    svm_prediction, svm_reasons, svm_decision_score = ml_predict(
        svm_raw_payload
    )

    final_prediction = svm_prediction

    all_reasons = rule_reasons.copy()

    print("\n[LINEAR SVM ANALYSIS]")
    print("Payload:", repr(svm_raw_payload))
    print("Prediction:", svm_prediction)
    print("Decision score:", round(svm_decision_score, 4))

    if svm_prediction == 1:

        all_reasons.append(
            "Linear SVM detected malicious payload"
        )

    # --------------------------------------
    # Layer 3: Selective DistilBERT
    # --------------------------------------

    transformer_raw_payload = collect_transformer_data()

    transformer_payload = normalize(
        transformer_raw_payload
    )

    disagreement = (
        (rule_score > 0 and svm_prediction == 0)
        or
        (rule_score == 0 and svm_prediction == 1)
    )

    if disagreement:

        print("\n[TRANSFORMER ACTIVATED]")

        print(
            "Reason: Rule and Linear SVM predictions disagree."
        )

        transformer_prediction = transformer_predict(
            transformer_payload
        )

        print(
            "DistilBERT prediction:",
            transformer_prediction
        )

        final_prediction = int(
            svm_prediction == 1
            or transformer_prediction == 1
        )

        if transformer_prediction == 1:

            all_reasons.append(
                "DistilBERT detected malicious payload"
            )

    else:

        print("\n[TRANSFORMER SKIPPED]")

        print(
            "Reason: No disagreement requiring escalation."
        )

    # --------------------------------------
    # Layer 4: HYBRID RISK CALCULATION
    # --------------------------------------

    ml_score = ML_SCORE if final_prediction == 1 else 0

    total_score = rule_score + ml_score

    # Request details for dashboard
    method = request.method

    path = request.full_path

    if path.endswith("?"):
        path = path[:-1]

    # --------------------------------------
    # Layer 5: SECURITY DECISION
    # --------------------------------------

    if total_score >= BLOCK_THRESHOLD:

        print("\n[BLOCKED REQUEST]")

        print("Rule Score:", rule_score)
        print("ML Score:", ml_score)
        print("Total Risk Score:", total_score)
        print("Reasons:", all_reasons)

        # Save blocked request
        save_waf_log(
            method,
            path,
            rule_score,
            ml_score,
            total_score,
            all_reasons,
            "BLOCKED"
        )

        abort(
            403,
            description="Request blocked due to security policy"
        )

    elif total_score > 0:

        print("\n[SUSPICIOUS REQUEST]")

        print("Rule Score:", rule_score)
        print("ML Score:", ml_score)
        print("Total Risk Score:", total_score)
        print("Reasons:", all_reasons)

        # Save suspicious request
        save_waf_log(
            method,
            path,
            rule_score,
            ml_score,
            total_score,
            all_reasons,
            "SUSPICIOUS"
        )

    else:

        print("\n[SAFE REQUEST]")

        # Save safe request
        save_waf_log(
            method,
            path,
            rule_score,
            ml_score,
            total_score,
            all_reasons,
            "ALLOWED"
        )


# ==========================================
# 12. FLASK ROUTES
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
# 13. RUN APPLICATION
# ==========================================

if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5001,
        debug=True
    )
