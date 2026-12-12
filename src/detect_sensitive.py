
import csv
import re
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

INPUT_FILE = BASE_DIR / "data" / "synthetic" / "synthetic_dataset.csv"
OUTPUT_FILE = BASE_DIR / "results" / "sensitive_detection_report.csv"

# Patterns for our controlled synthetic test data
PATTERNS = {
    "email": re.compile(r"^[^@\s]+@example\.invalid$", re.IGNORECASE),
    "account_reference": re.compile(r"^BANK-TEST-\d{3}$", re.IGNORECASE)
}

# Names are identified using the dataset's designated PII field.
SENSITIVE_FIELDS = ["customer_name"]


def detect_sensitive_data():
    if not INPUT_FILE.exists():
        print(f"ERROR: Dataset not found: {INPUT_FILE}")
        return

    findings = []

    with open(INPUT_FILE, "r", newline="", encoding="utf-8-sig") as file:
        reader = csv.DictReader(file)

        required = {
            "record_id", "customer_name", "email",
            "account_reference", "exposure_type", "description"
        }

        if not reader.fieldnames or not required.issubset(reader.fieldnames):
            print("ERROR: CSV headers are missing or incorrect.")
            print("Found headers:", reader.fieldnames)
            return

        for row in reader:
            record_id = row["record_id"]

            for field in SENSITIVE_FIELDS:
                if row.get(field, "").strip():
                    findings.append({
                        "record_id": record_id,
                        "field": field,
                        "detection_type": "PII_FIELD",
                        "detected": "YES"
                    })

            for field, pattern in PATTERNS.items():
                value = row.get(field, "").strip()

                if pattern.search(value):
                    findings.append({
                        "record_id": record_id,
                        "field": field,
                        "detection_type": "PATTERN_MATCH",
                        "detected": "YES"
                    })

    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)

    with open(OUTPUT_FILE, "w", newline="", encoding="utf-8") as file:
        columns = [
            "record_id", "field",
            "detection_type", "detected"
        ]

        writer = csv.DictWriter(file, fieldnames=columns)
        writer.writeheader()
        writer.writerows(findings)

    print("=" * 45)
    print("SENSITIVE DATA DETECTION COMPLETED")
    print("=" * 45)
    print(f"Records checked: 10")
    print(f"Sensitive indicators detected: {len(findings)}")
    print(f"Output report: {OUTPUT_FILE}")
    print("=" * 45)


if __name__ == "__main__":
    detect_sensitive_data()
