"""Seed the invoices table with fictional records for the dashboard.

Every vendor, invoice number and amount below is fictional. Running the
script again is safe: records already on file (same vendor and invoice
number) are left alone.

On iscs2:
    ssh dokku@iscs2.gcsu.edu run beyza-ozsoy-6299-project python seed_invoices.py
"""

import os
import random
from datetime import date
from urllib.parse import urlparse, unquote

import pymysql

VENDORS = [
    # (vendor, invoice prefix, typical subtotal range, tax rate)
    ("Harbor Line Supply Co.", "HLS", (180, 1400), 0.08),
    ("Coastal Paper & Packaging", "CPP", (90, 650), 0.07),
    ("Palmetto Cleaning Supplies", "PCS", (60, 320), 0.07),
    ("Grand Strand Office Mart", "GSO", (40, 480), 0.08),
    ("Blue Heron Display Fixtures", "BHD", (400, 2600), 0.08),
    ("Seaside Signage Studio", "SSS", (150, 900), 0.07),
    ("Lowcountry Freight Partners", "LFP", (220, 1100), 0.0),
    ("Tidewater POS Services", "TPS", (75, 410), 0.07),
]

MONTHS = [(2026, 6), (2026, 7), (2026, 8), (2026, 9), (2026, 10), (2026, 11)]
COUNT = 36


def connect():
    url = urlparse(os.environ["DATABASE_URL"])
    return pymysql.connect(
        host=url.hostname, port=url.port or 3306,
        user=unquote(url.username or ""), password=unquote(url.password or ""),
        database=url.path.lstrip("/"), charset="utf8mb4",
        cursorclass=pymysql.cursors.DictCursor,
    )


def build_records():
    rng = random.Random(6299)
    records = []

    for i in range(COUNT):
        vendor, prefix, (low, high), rate = VENDORS[i % len(VENDORS)]
        year, month = MONTHS[i % len(MONTHS)]
        day = rng.randint(1, 28)
        subtotal = round(rng.uniform(low, high), 2)
        shipping = round(rng.uniform(15, 85), 2) if rng.random() < 0.35 else None
        discount = round(subtotal * 0.1, 2) if rng.random() < 0.15 else None
        tax = round(subtotal * rate, 2)
        total = round(subtotal - (discount or 0) + (shipping or 0) + tax, 2)

        # A few records stand in for invoices whose tax line could not be read.
        needs_review = i in (5, 14, 23, 31)
        review_fields = "Tax" if needs_review else ""

        records.append({
            "vendor": vendor,
            "invoice_number": f"{prefix}-{year}{month:02d}-{100 + i}",
            "invoice_date": date(year, month, day),
            "invoice_date_text": date(year, month, day).strftime("%b %d, %Y"),
            "subtotal": subtotal,
            "discount": discount,
            "shipping": shipping,
            "tax": None if needs_review else tax,
            "total": total,
            "needs_review": 1 if needs_review else 0,
            "review_fields": review_fields,
            # Three invoices were "uploaded twice" so the duplicate check has something to show.
            "duplicate_attempts": 1 if i in (3, 17, 28) else 0,
        })

    return records


def main():
    connection = connect()
    inserted = 0

    try:
        with connection.cursor() as cursor:
            for r in build_records():
                cursor.execute(
                    """
                    INSERT IGNORE INTO invoices (
                        saved_by, source_pdf, vendor, invoice_number, invoice_date_text,
                        invoice_date, subtotal, discount, shipping, tax, total,
                        needs_review, review_fields, duplicate_attempts
                    )
                    VALUES ('seed', 'seed_invoices.py', %(vendor)s, %(invoice_number)s,
                            %(invoice_date_text)s, %(invoice_date)s, %(subtotal)s, %(discount)s,
                            %(shipping)s, %(tax)s, %(total)s, %(needs_review)s,
                            %(review_fields)s, %(duplicate_attempts)s)
                    """,
                    r,
                )
                inserted += cursor.rowcount

        connection.commit()
    finally:
        connection.close()

    print(f"Seeded {inserted} new fictional invoices ({COUNT} defined).")


if __name__ == "__main__":
    main()
