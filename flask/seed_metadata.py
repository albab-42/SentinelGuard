"""Seed the local database with known spam/phishing email headers from spam_assassin.csv.

Replaces the old MongoDB seeding script (flask/test.py). The records feed the header
"metadata matching" used when an email is flagged. Run once from the flask/ folder:

    ..\\venv\\Scripts\\python.exe seed_metadata.py [path\\to\\spam_assassin.csv]   (default: backend\\dataset\\spam_assassin.csv)
"""
import csv
import os
import re
import sys

import storage

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_CSV = os.path.join(BASE_DIR, "..", "backend", "dataset", "spam_assassin.csv")


def parse_email_metadata(raw_text):
    def first(pattern):
        match = re.search(pattern, raw_text)
        return match.group(1).strip() if match else "Unknown"

    return {
        "from": first(r"From:\s*([^<\n]+<[^>]+>|[^<\n]+)"),
        "return_path": first(r"Return-Path:\s*<([^>]+)>"),
        "delivered_to": first(r"Delivered-To:\s*([^\n]+)"),
        "received": re.findall(r"Received:\s*([^\n]+)", raw_text),
        "date": first(r"Date:\s*([^\n]+)"),
        "subject": first(r"Subject:\s*([^\n]+)"),
        "content_type": first(r"Content-Type:\s*([^\n]+)"),
    }


def main(csv_path):
    csv.field_size_limit(10 ** 6)
    added = 0
    with open(csv_path, encoding="utf-8", errors="replace", newline="") as infile:
        reader = csv.reader(infile)
        next(reader, None)  # header: text,target
        for row in reader:
            if len(row) < 2 or row[1].strip() != "1":
                continue  # only spam/phishing examples are useful as "known bad" headers
            record = parse_email_metadata(row[0])
            record["is_phishing"] = 1
            record["reason"] = "SpamAssassin dataset"
            storage.add_phishing_metadata(record)
            added += 1
    print(f"Added {added} known-bad header records to {storage.DB_PATH}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else DEFAULT_CSV)
