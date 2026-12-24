
import joblib
import re
import urllib.parse

# Load saved model and vectorizer
model = joblib.load("waf_model.pkl")
vectorizer = joblib.load("vectorizer.pkl")


def normalize(text):
    for _ in range(3):
        text = urllib.parse.unquote(text)

    text = text.lower()

    text = re.sub(
        r"%u0*([0-9a-fA-F]{2})",
        lambda m: chr(int(m.group(1), 16)),
        text
    )

    return text


def test_payload(payload):
    normalized_payload = normalize(payload)

    features = vectorizer.transform([normalized_payload])
    prediction = model.predict(features)[0]
    probabilities = model.predict_proba(features)[0]

    print("Normal probability:", round(probabilities[0], 4))
    print("Malicious probability:", round(probabilities[1], 4))
    if prediction == 1:
        result = "MALICIOUS"
    else:
        result = "NORMAL"

    print(f"\nInput: {payload}")
    print(f"Prediction: {result}")


# Test samples
test_payload("GET /home HTTP/1.1")
test_payload("GET /products?id=10 HTTP/1.1")
test_payload("' OR 1=1 --")
test_payload("<script>alert(1)</script>")
test_payload("../../etc/passwd")
test_payload("cat /etc/passwd;")
test_payload("%0d%0aSet-Cookie: injected=true")

print("\n===== COMBINED REQUEST TESTS =====")

test_payload("GET / HTTP/1.1")
test_payload("GET /test HTTP/1.1")
test_payload("GET /test HTTP/1.1 Host: 127.0.0.1:5000")
test_payload("GET /test?id=' OR 1=1 -- HTTP/1.1")
print("\n===== NORMAL REQUEST COMPARISON =====")

test_payload("/test")
test_payload("GET /test HTTP/1.1")