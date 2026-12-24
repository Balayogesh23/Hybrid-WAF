
import pandas as pd

train = pd.read_csv("transformer/data/train.csv")
test = pd.read_csv("transformer/data/test.csv")

def normalize(text):
    return str(text).strip().lower()

train["normalized"] = train["text"].map(normalize)
test["normalized"] = test["text"].map(normalize)

overlap = set(train["normalized"]) & set(test["normalized"])

print("===== DUPLICATE DETAILS =====")
print("Number of overlapping samples:", len(overlap))

for sample in overlap:
    print("\nDuplicate text:", repr(sample))

    print("\nTraining record:")
    print(train[train["normalized"] == sample][["text", "label", "category"]].to_string(index=False))

    print("\nTesting record:")
    print(test[test["normalized"] == sample][["text", "label", "category"]].to_string(index=False))
