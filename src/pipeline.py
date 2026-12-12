
import csv
import re
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

INPUT_FILE = BASE_DIR / "data" / "synthetic" / "synthetic_dataset.csv"
SANITIZED_FILE = BASE_DIR / "data" / "sanitized" / "pipeline_output.csv"
REPORT_FILE = BASE_DIR / "results" / "pipeline_detection_report.csv"

REDACTION_RULES = {
    "customer_name": "[REDACTED_NAME]",
    "email": "[REDACTED_EMAIL]",
    "account_reference": "[REDACTED_ACCOUNT]"
}

PATTERNS = {
    "email": re.compile(r"^[^@\s]+@example\.invalid$", re.I),
    "account_reference": re.compile(r"^BANK-TEST-\d{3}$", re.I)
}


def process_dataset():
    if not INPUT_FILE.exists():
        print("ERROR: Input dataset not found.")
        return

    with open(INPUT_FILE, "r", newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)

        required = {
            "record_id", "customer_name", "email",
            "account_reference", "exposure_type", "description"
        }

        if not reader.fieldnames or not required.issubset(reader.fieldnames):
            print("ERROR: Invalid CSV headers.")
            print("Found:", reader.fieldnames)
            return

        records = list(reader)
        columns = reader.fieldnames

    sanitized_records = []
    detection_report = []
    redaction_count = 0

    for record in records:
        for field, replacement in REDACTION_RULES.items():
            value = record.get(field, "").strip()

            detected = False

            if field == "customer_name" and value:
                detected = True

            elif field in PATTERNS and PATTERNS[field].search(value):
                detected = True

            if detected:
                detection_report.append({
                    "record_id": record["record_id"],
                    "field": field,
                    "detection_status": "DETECTED",
                    "sanitization_status": "REDACTED"
                })

                record[field] = replacement
                redaction_count += 1

        sanitized_records.append(record)

    SANITIZED_FILE.parent.mkdir(parents=True, exist_ok=True)
    REPORT_FILE.parent.mkdir(parents=True, exist_ok=True)

    with open(SANITIZED_FILE, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=columns)
        writer.writeheader()
        writer.writerows(sanitized_records)

    with open(REPORT_FILE, "w", newline="", encoding="utf-8") as f:
        report_columns = [
            "record_id", "field",
            "detection_status", "sanitization_status"
        ]
        writer = csv.DictWriter(f, fieldnames=report_columns)
        writer.writeheader()
        writer.writerows(detection_report)

    print("=" * 48)
    print("INTEGRATED SECURITY PROCESSING PIPELINE")
    print("=" * 48)
    print(f"Records processed: {len(records)}")
    print(f"Sensitive indicators detected: {len(detection_report)}")
    print(f"Values sanitized: {redaction_count}")
    print(f"Sanitized output: {SANITIZED_FILE}")
    print(f"Detection report: {REPORT_FILE}")
    print("=" * 48)


if __name__ == "__main__":
    process_dataset()
