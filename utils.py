
from pathlib import Path

DATASET_PATH = Path("data/cleaned")


def load_payloads(file_path, label):
    data = []

    with open(file_path, "r", encoding="utf-8") as file:
        for line in file:
            payload = line.strip()

            if payload:
                data.append((payload, label))

    return data


def load_all_data():
    dataset = []

    # Normal requests = 0
    dataset += load_payloads(
        DATASET_PATH / "normal" / "normal.txt", 0
    )

    # All attack categories = 1
    attack_categories = [
        "sqli",
        "xss",
        "crlf",
        "path_traversal",
        "command_injection"
    ]

    for category in attack_categories:
        file_path = (
            DATASET_PATH / "attacks" / category / f"{category}.txt"
        )
        dataset += load_payloads(file_path, 1)

    return dataset


if __name__ == "__main__":
    data = load_all_data()

    normal_count = sum(1 for _, label in data if label == 0)
    malicious_count = sum(1 for _, label in data if label == 1)

    print("===== BINARY DATASET SUMMARY =====")
    print("Total samples:", len(data))
    print("Normal samples:", normal_count)
    print("Malicious samples:", malicious_count)
    print("Labels:", set(label for _, label in data))
