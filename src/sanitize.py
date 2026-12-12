
import csv
import re
from pathlib import Path

# Project directory
BASE_DIR = Path(__file__).resolve().parent.parent

# Input and output files
INPUT_FILE = BASE_DIR / "data" / "synthetic" / "synthetic_dataset.csv"
OUTPUT_FILE = BASE_DIR / "data" / "sanitized" / "sanitized_dataset.csv"

# Sensitive fields and their replacement labels
SENSITIVE_FIELDS = {
    "customer_name": "[REDACTED_NAME]",
    "email": "[REDACTED_EMAIL]",
    "account_reference": "[REDACTED_ACCOUNT]"
}


def sanitize_value(field_name, value):
    """Replace sensitive values with safe placeholders."""

    if field_name in SENSITIVE_FIELDS and value.strip():
        return SENSITIVE_FIELDS[field_name]

    return value


def sanitize_dataset():
    if not INPUT_FILE.exists():
        print(f"ERROR: Input file not found: {INPUT_FILE}")
        return

    with open(INPUT_FILE, "r", newline="", encoding="utf-8-sig") as file:
        reader = csv.DictReader(file)

        if not reader.fieldnames:
            print("ERROR: CSV headers are missing.")
            return

        required_fields = {
            "record_id",
            "customer_name",
            "email",
            "account_reference",
            "exposure_type",
            "description"
        }

        missing = required_fields - set(reader.fieldnames)

        if missing:
            print(f"ERROR: Missing CSV columns: {sorted(missing)}")
            print(f"Found columns: {reader.fieldnames}")
            return

        records = list(reader)

    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)

    redacted_count = 0

    with open(OUTPUT_FILE, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=reader.fieldnames)
        writer.writeheader()

        for record in records:
            for field, replacement in SENSITIVE_FIELDS.items():
                if record.get(field, "").strip():
                    record[field] = sanitize_value(
                        field, record[field]
                    )
                    redacted_count += 1

            writer.writerow(record)

    print("=" * 45)
    print("DATA SANITIZATION COMPLETED")
    print("=" * 45)
    print(f"Records processed: {len(records)}")
    print(f"Sensitive fields redacted: {redacted_count}")
    print(f"Output file: {OUTPUT_FILE}")
    print("=" * 45)


if __name__ == "__main__":
    sanitize_dataset()
