
import streamlit as st
import pandas as pd
import re
import os
import hashlib
import hmac
import secrets
from urllib.parse import urlparse, unquote
import pymysql


# DATABASE CONNECTION AND AUTHENTICATION

def get_database_connection():
    database_url = os.environ.get("DATABASE_URL")

    if not database_url:
        raise RuntimeError("Database connection is not configured.")

    parsed_url = urlparse(database_url)

    return pymysql.connect(
        host=parsed_url.hostname,
        port=parsed_url.port or 3306,
        user=unquote(parsed_url.username or ""),
        password=unquote(parsed_url.password or ""),
        database=parsed_url.path.lstrip("/"),
        charset="utf8mb4",
        cursorclass=pymysql.cursors.DictCursor,
        connect_timeout=10
    )


def hash_password(password):
    salt = secrets.token_hex(16)

    password_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        600000
    ).hex()

    return f"{salt}${password_hash}"


def verify_password(password, stored_hash):
    try:
        salt, original_hash = stored_hash.split("$")

        new_hash = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt.encode("utf-8"),
            600000
        ).hex()

        return hmac.compare_digest(new_hash, original_hash)

    except (ValueError, AttributeError):
        return False


def initialize_user_table():
    connection = get_database_connection()

    try:
        with connection.cursor() as cursor:
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    username VARCHAR(100) NOT NULL UNIQUE,
                    password_hash VARCHAR(255) NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)

        connection.commit()

    finally:
        connection.close()


SESSION_HOURS = 8


def _token_hash(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def initialize_session_table():
    connection = get_database_connection()

    try:
        with connection.cursor() as cursor:
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS login_sessions (
                    token_hash CHAR(64) PRIMARY KEY,
                    username VARCHAR(100) NOT NULL,
                    expires_at DATETIME NOT NULL
                )
            """)

        connection.commit()

    finally:
        connection.close()


def create_login_session(username):
    token = secrets.token_urlsafe(32)
    token_hash = _token_hash(token)

    connection = get_database_connection()

    try:
        with connection.cursor() as cursor:
            cursor.execute(
                "DELETE FROM login_sessions WHERE expires_at <= NOW()"
            )

            cursor.execute(
                """
                INSERT INTO login_sessions (token_hash, username, expires_at)
                VALUES (%s, %s, DATE_ADD(NOW(), INTERVAL %s HOUR))
                """,
                (token_hash, username, SESSION_HOURS)
            )

        connection.commit()

    finally:
        connection.close()

    return token


def user_for_login_session(token):
    if not token or len(token) > 100:
        return None

    connection = get_database_connection()

    try:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT username
                FROM login_sessions
                WHERE token_hash = %s AND expires_at > NOW()
                """,
                (_token_hash(token),)
            )

            result = cursor.fetchone()
            return result["username"] if result else None

    finally:
        connection.close()


def end_login_session(token):
    if not token:
        return

    connection = get_database_connection()

    try:
        with connection.cursor() as cursor:
            cursor.execute(
                "DELETE FROM login_sessions WHERE token_hash = %s",
                (_token_hash(token),)
            )

        connection.commit()

    finally:
        connection.close()


# SAVED INVOICES (MySQL)
# Every reviewed invoice is stored here so the dashboard can summarise it.
# A second upload of the same vendor + invoice number is not stored again;
# it is counted as a duplicate caught instead.

REQUIRED_FIELDS = ["Vendor", "Invoice Number", "Date", "Subtotal", "Tax", "Total"]


def initialize_invoice_table():
    connection = get_database_connection()

    try:
        with connection.cursor() as cursor:
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS invoices (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    saved_by VARCHAR(100),
                    source_pdf VARCHAR(255),
                    vendor VARCHAR(255),
                    invoice_number VARCHAR(100),
                    invoice_date_text VARCHAR(100),
                    invoice_date DATE NULL,
                    subtotal DECIMAL(12, 2) NULL,
                    discount DECIMAL(12, 2) NULL,
                    shipping DECIMAL(12, 2) NULL,
                    tax DECIMAL(12, 2) NULL,
                    total DECIMAL(12, 2) NULL,
                    needs_review TINYINT(1) NOT NULL DEFAULT 0,
                    review_fields VARCHAR(255),
                    duplicate_attempts INT NOT NULL DEFAULT 0,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    UNIQUE KEY uniq_vendor_invoice (vendor, invoice_number)
                )
            """)

        connection.commit()

    finally:
        connection.close()


def parse_money(value):
    if value is None:
        return None

    text = str(value).strip()

    if not text or text.lower().startswith("needs review"):
        return None

    text = re.sub(r"(?i)usd|\$|,|\s", "", text)

    try:
        return round(float(text), 2)
    except ValueError:
        return None


def parse_invoice_date(value):
    if value is None:
        return None

    text = str(value).strip()

    if not text or text.lower().startswith("needs review"):
        return None

    text = re.sub(r"\s+,", ",", text)

    for day_first in (False, True):
        parsed = pd.to_datetime(text, errors="coerce", dayfirst=day_first)

        if pd.notna(parsed):
            return parsed.date()

    return None


def clean_text(value):
    if value is None:
        return None

    text = str(value).strip()

    if not text or text.lower().startswith("needs review"):
        return None

    return text


def save_invoices(rows, saved_by):
    """Save reviewed rows. Returns (saved, duplicates, skipped)."""
    saved = duplicates = skipped = 0
    connection = get_database_connection()

    try:
        with connection.cursor() as cursor:
            for row in rows:
                vendor = clean_text(row.get("Vendor"))
                invoice_number = clean_text(row.get("Invoice Number"))

                if not vendor or not invoice_number:
                    skipped += 1
                    continue

                values = {
                    "Vendor": vendor,
                    "Invoice Number": invoice_number,
                    "Date": parse_invoice_date(row.get("Date")),
                    "Subtotal": parse_money(row.get("Subtotal")),
                    "Tax": parse_money(row.get("Tax")),
                    "Total": parse_money(row.get("Total")),
                }
                missing = [name for name in REQUIRED_FIELDS if values[name] is None]

                cursor.execute(
                    "SELECT id FROM invoices WHERE vendor = %s AND invoice_number = %s",
                    (vendor, invoice_number)
                )
                existing = cursor.fetchone()

                if existing:
                    cursor.execute(
                        "UPDATE invoices SET duplicate_attempts = duplicate_attempts + 1 WHERE id = %s",
                        (existing["id"],)
                    )
                    duplicates += 1
                    continue

                cursor.execute(
                    """
                    INSERT INTO invoices (
                        saved_by, source_pdf, vendor, invoice_number,
                        invoice_date_text, invoice_date, subtotal, discount,
                        shipping, tax, total, needs_review, review_fields
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        saved_by,
                        clean_text(row.get("Source PDF")),
                        vendor,
                        invoice_number,
                        clean_text(row.get("Date")),
                        values["Date"],
                        values["Subtotal"],
                        parse_money(row.get("Discount")),
                        parse_money(row.get("Shipping")),
                        values["Tax"],
                        values["Total"],
                        1 if missing else 0,
                        ", ".join(missing),
                    )
                )
                saved += 1

        connection.commit()

    finally:
        connection.close()

    return saved, duplicates, skipped


def load_saved_invoices():
    connection = get_database_connection()

    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT * FROM invoices ORDER BY invoice_date DESC, id DESC")
            return pd.DataFrame(cursor.fetchall())

    finally:
        connection.close()


def create_demo_user():
    username = os.environ.get("DEMO_USERNAME")
    password = os.environ.get("DEMO_PASSWORD")

    if not username or not password:
        return

    connection = get_database_connection()

    try:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                INSERT IGNORE INTO users (username, password_hash)
                VALUES (%s, %s)
                """,
                (username, hash_password(password))
            )

        connection.commit()

    finally:
        connection.close()


def authenticate_user(username, password):
    connection = get_database_connection()

    try:
        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT password_hash FROM users WHERE username = %s",
                (username,)
            )

            user = cursor.fetchone()

        if user and verify_password(password, user["password_hash"]):
            return True

        return False

    finally:
        connection.close()

def extract_invoice_fields(text):
    """Extract invoice fields and flag values that need review."""

    fields = {
        "Vendor": None,
        "Invoice Number": None,
        "Date": None,
        "Subtotal": None,
        "Discount": None,
        "Shipping": None,
        "Tax": None,
        "Total": None,
    }

    lines = [line.strip() for line in text.splitlines() if line.strip()]

   
    # Invoice number: require a specific invoice identifier label.
    invoice_patterns = [
        r"\bINVOICE\s+(?:NO\.?|NUMBER)\s*:?\s*([A-Za-z0-9]+(?:[-/][A-Za-z0-9]+)*)",
        r"\bINVOICE\s*#\s*:?\s*([A-Za-z0-9_]+(?:[-/][A-Za-z0-9_]+)*)",
        r"\bINVOICE\s*:\s*([A-Za-z0-9]+(?:[-/][A-Za-z0-9]+)*)",
        r"\bINVOICE\s+([A-Za-z0-9]+(?:[-/][A-Za-z0-9]+)*)",
    ]

    match = None

    for pattern in invoice_patterns:
        match = re.search(pattern, text, re.IGNORECASE)
        if match:
            break

    if match:
        invoice_number = match.group(1).strip()

        invalid_values = {
            "undefined",
            "none",
            "null",
            "n/a",
            "na",
             "invoice",
        }

        if invoice_number.lower() not in invalid_values:
            fields["Invoice Number"] = invoice_number


    # Vendor: identify a suitable company name before OR after the invoice number.

    invoice_line_index = None

    # Find the invoice heading or invoice number line.
    for index, line in enumerate(lines):
        if re.search(r"\bINVOICE\b", line, re.IGNORECASE):
            invoice_line_index = index
            break

    # Check whether a candidate looks like a vendor name.
    def is_vendor_candidate(candidate):
        upper_candidate = candidate.upper()

        excluded_labels = (
            "INVOICE", "BILL TO:", "BILL TO", "SHIP TO:",
            "SHIP TO", "DATE:", "SHIP MODE:", "BALANCE DUE:",
            "SUBTOTAL:", "DISCOUNT:", "SHIPPING:", "TAX:",
            "TOTAL:", "NOTES:", "TERMS:", "CURRENCY:", "CURRENCY", "COMMERCIAL INVOICE",
            "INVOICE DATE", "INVOICE NUMBER", "DUE DATE",
            "TERMS", "STATUS", "CUSTOMER", "VENDOR", "DESCRIPTION", "AMOUNT", "S.NO.", "S.NO",
            "INVOICE #", "INVOICE #:",
        )

        if (
            "@" in candidate
            or ":" in candidate
            or re.search(r"\d", candidate)
            or len(candidate) <= 2
            or upper_candidate in excluded_labels
            or upper_candidate in ("QL",)
        ):
            return False

        return True

    # AWS vendor: identify the company named in the service statement.
    aws_vendor_match = re.search(
        r"All AWS Services are sold by\s+(Amazon Web Services, Inc\.)",
        text,
        re.IGNORECASE
    )

    if aws_vendor_match:
        fields["Vendor"] = aws_vendor_match.group(1).strip()
    
    # Seller label: recognize invoices that identify the vendor as Seller.
    seller_match = re.search(
        r"^\s*Seller\s*:\s*(.+?)\s*$",
        text,
        re.IGNORECASE | re.MULTILINE
    )

    if seller_match and fields["Vendor"] is None:
        fields["Vendor"] = seller_match.group(1).strip()

    # Global Wholesaler invoice layout:
    # The vendor name appears below the company heading.
    global_wholesaler_vendor_match = re.search(
        r"\bGlobal Wholesaler\s*\n\s*(Azure Interior)\s*\n",
        text,
        re.IGNORECASE
    )

    if global_wholesaler_vendor_match and fields["Vendor"] is None:
        fields["Vendor"] = global_wholesaler_vendor_match.group(1).strip()

    if invoice_line_index is not None and fields["Vendor"] is None:

        # First, look AFTER the invoice heading.
        # This supports Northwind and SuperStore layouts.
        for candidate in lines[invoice_line_index + 1:invoice_line_index + 4]:
            if is_vendor_candidate(candidate):
                fields["Vendor"] = candidate
                break

        # If no vendor was found after the invoice heading,
        # look BEFORE it (for layouts such as Quantum Leaf).
        if fields["Vendor"] is None:
            for candidate in reversed(lines[:invoice_line_index]):
                if is_vendor_candidate(candidate):
                    fields["Vendor"] = candidate
                    break

    # Date: recognize common US formats and ISO dates.
    # Prioritize the date specifically labeled Invoice Date.

    date_match = re.search(
        r"\bInvoice\s+Date\s*:?\s*("
        r"\d{4}-\d{1,2}-\d{1,2}"
        r"|"
        r"\d{1,2}/\d{1,2}/\d{2,4}"
        r"|"
        r"[A-Za-z]{3,9}\s+\d{1,2}\s*,?\s*\d{4}"
        r"|"
        r"\d{1,2}\s+[A-Za-z]{3,9}\s+\d{4}"
        r")",
        text,
        re.IGNORECASE
    )

    # Fall back to the existing general date recognition
    # if no Invoice Date label is found.
    if not date_match:
        date_match = re.search(
            r"\b("
            r"\d{4}-\d{1,2}-\d{1,2}"
            r"|"
            r"\d{1,2}/\d{1,2}/\d{2,4}"
            r"|"
            r"[A-Za-z]{3,9}\s+\d{1,2}\s*,?\s*\d{4}"
            r"|"
            r"\d{1,2}\s+[A-Za-z]{3,9}\s+\d{4}"
            r")\b",
            text
        )

    if date_match:
        fields["Date"] = date_match.group(1).strip()

    
    # Monetary amounts: recognize amounts after labels,
    # including amounts on the following line.
    for label in ("Subtotal", "Discount", "Shipping"):
        pattern = (
            rf"\b{label}\b"
            rf"\s*(?:\([^)]*\))?"
            rf"\s*:?\s*(?:USD\s*)?\$?\s*"
            rf"([\d,]+\.\d{{2}})"
        )

        amount_match = re.search(pattern, text, re.IGNORECASE)

        if amount_match:
            fields[label] = amount_match.group(1)

    # Global Wholesaler: select the final invoice-level subtotal
    # before the vendor block, rather than a product section subtotal.
    global_wholesaler_layout_match = re.search(
        r"\bGlobal Wholesaler\s*\n\s*Azure Interior\b",
        text,
        re.IGNORECASE
    )

    if global_wholesaler_layout_match:
        subtotal_text = text[:global_wholesaler_layout_match.start()]
        global_wholesaler_subtotals = re.findall(
            r"\bSubtotal\s*:?\s*\$?\s*([\d,]+\.\d{2})",
            subtotal_text,
            re.IGNORECASE
        )

        if global_wholesaler_subtotals:
            fields["Subtotal"] = global_wholesaler_subtotals[-1]

    # Recognize Promo labels as Discount.
    # Example: PROMO-SAVE10 -$57.00

    if fields["Discount"] is None:
        promo_pattern = (
            r"\bPROMO(?:[-\s][A-Z0-9]+)*"
            r"\s*:?\s*-?\s*\$?\s*"
            r"([\d,]+\.\d{2})"
        )

        promo_match = re.search(
            promo_pattern,
            text,
            re.IGNORECASE
        )

        if promo_match:
            fields["Discount"] = promo_match.group(1)

    # Recognize alternative labels for Shipping.
    if fields["Shipping"] is None:
        shipping_alternative_pattern = (
            r"\b(?:Delivery\s+Charge|Delivery\s+Fee|Freight|Shipping\s*&\s*Handling)\b"
            r"\s*:?\s*(?:USD\s*)?\$?\s*"
            r"([\d,]+\.\d{2})"
        )

        shipping_match = re.search(
            shipping_alternative_pattern,
            text,
            re.IGNORECASE
        )

        if shipping_match:
            fields["Shipping"] = shipping_match.group(1)


    # SuperStore layout: amounts appear BEFORE their labels.
    # Recognize three amounts followed by Subtotal, Shipping, and Total.

    summary_pattern = (
        r"(\$?[\d,]+\.\d{2})\s+"
        r"(\$?[\d,]+\.\d{2})\s+"
        r"(\$?[\d,]+\.\d{2})\s+"
        r"Subtotal\s*:?\s+"
        r"Shipping\s*:?\s+"
        r"Total\s*:?"
    )

    summary_match = re.search(
        summary_pattern,
        text,
        re.IGNORECASE
    )

    if summary_match:
        if fields["Subtotal"] is None:
            fields["Subtotal"] = summary_match.group(1).replace("$", "")

        if fields["Shipping"] is None:
            fields["Shipping"] = summary_match.group(2).replace("$", "")

        if fields["Total"] is None:
            fields["Total"] = summary_match.group(3).replace("$", "")
    
    # SuperStore layout with Discount:
    # Four amounts appear before Subtotal, Discount, Shipping, and Total.

    superstore_discount_summary_pattern = (
        r"(\$?\s*[\d,]+\.\d{2})\s+"
        r"(\$?\s*[\d,]+\.\d{2})\s+"
        r"(\$?\s*[\d,]+\.\d{2})\s+"
        r"(\$?\s*[\d,]+\.\d{2})\s+"
        r"Subtotal\s*:?\s*"
        r"Discount(?:\s*\([^)]*\))?\s*:?\s*"
        r"Shipping\s*:?\s*"
        r"Total\s*:?"
    )

    superstore_discount_summary_match = re.search(
        superstore_discount_summary_pattern,
        text,
        re.IGNORECASE
    )

    if superstore_discount_summary_match:
        fields["Subtotal"] = superstore_discount_summary_match.group(1).replace("$", "").strip()
        fields["Discount"] = superstore_discount_summary_match.group(2).replace("$", "").strip()
        fields["Shipping"] = superstore_discount_summary_match.group(3).replace("$", "").strip()
        fields["Total"] = superstore_discount_summary_match.group(4).replace("$", "").strip()

    # Alternative summary layout:
    # Amounts appear before Subtotal, Tax, and Total labels.
    alternative_summary_pattern = (
        r"(\$?[\d,]+\.\d{2})\s+"
        r"(\$?[\d,]+\.\d{2})\s+"
        r"(\$?[\d,]+\.\d{2})\s+"
        r"Subtotal\s*:?\s*"
        r"Tax\s*(?:\([^)]*\))?\s*:?\s*"
        r"Total\s*:?"
    )

    alternative_summary_match = re.search(
        alternative_summary_pattern,
        text,
        re.IGNORECASE
    )

    if alternative_summary_match:
        if fields["Subtotal"] is None:
            fields["Subtotal"] = alternative_summary_match.group(1).replace("$", "")

        if fields["Tax"] is None:
            fields["Tax"] = alternative_summary_match.group(2).replace("$", "")

        if fields["Total"] is None:
            fields["Total"] = alternative_summary_match.group(3).replace("$", "")

    # European invoice summary: recognize comma decimal separators.
    european_summary_pattern = (
        r"\bSUMMARY\b.*?"
        r"(\d{1,3}(?:\.\d{3})*,\d{2})\s+"
        r"(\d{1,3}(?:\.\d{3})*,\d{2})\s+"
        r"(\d{1,3}(?:\.\d{3})*,\d{2})\s+"
        r"Total\b"
    )

    european_summary_match = re.search(
        european_summary_pattern,
        text,
        re.IGNORECASE | re.DOTALL
    )

    if european_summary_match:
        if fields["Subtotal"] is None:
            fields["Subtotal"] = european_summary_match.group(1).replace(".", "").replace(",", ".")

        if fields["Tax"] is None:
            fields["Tax"] = european_summary_match.group(2).replace(".", "").replace(",", ".")

        if fields["Total"] is None:
            fields["Total"] = european_summary_match.group(3).replace(".", "").replace(",", ".")
    
    # Tax: recognize Tax, Sales Tax, and GST labels.
    # Supports variable percentages using pct, percent, or %.

    tax_pattern = (
        r"\b(?:Sales\s+)?(?:Tax|GST)\b"
        r"\s*(?:\(?\s*\d+(?:\.\d+)?\s*(?:pct|percent|%)\s*\)?)?"
        r"\s*:?\s*(?:USD\s*)?\$?\s*"
        r"([\d,]+\.\d{2})"
    )

    tax_match = re.search(
        tax_pattern,
        text,
        re.IGNORECASE
    )

    if tax_match:
        fields["Tax"] = tax_match.group(1)
    
    # Global Wholesaler: recognize tax shown on the line
    # following the percentage and taxable amount.
    global_wholesaler_tax_match = re.search(
        r"\bTax\s+\d+(?:\.\d+)?%\s+on\s+\$?\s*[\d,]+\.\d{2}"
        r"\s+\$?\s*([\d,]+\.\d{2})",
        text,
        re.IGNORECASE
    )

    if global_wholesaler_tax_match:
        fields["Tax"] = global_wholesaler_tax_match.group(1)

    # AWS summary: extract invoice-level amounts,
    # rather than individual service charges.
    aws_summary_pattern = (
        r"\bAWS\s+Service\s+Charges\s+\$?([\d,]+\.\d{2})\s+"
        r"Charges\s+\$?([\d,]+\.\d{2})\s+"
        r"Credits\s+\$?([\d,]+\.\d{2})\s+"
        r"Tax\s*\*?\s*\$?([\d,]+\.\d{2})"
        r".*?\bTotal\s+for\s+this\s+invoice\s+\$?([\d,]+\.\d{2})"
    )


    aws_summary_match = re.search(
        aws_summary_pattern,
        text,
        re.IGNORECASE | re.DOTALL
    )

    if aws_summary_match:
        fields["Subtotal"] = aws_summary_match.group(2)
        fields["Tax"] = aws_summary_match.group(4)
        fields["Total"] = aws_summary_match.group(5)


    # Total: recognize Total, Total Due, and similar labels.
    total_pattern = (
        r"\bTOTAL(?:\s+DUE)?\b"
        r"\s*:?\s*(?:USD\s*)?\$?\s*"
        r"([\d,]+\.\d{2})"
    )

    total_match = re.search(
        total_pattern,
        text,
        re.IGNORECASE
    )

    if (
        total_match
        and not aws_summary_match
        and not alternative_summary_match
        and not european_summary_match
    ):
        fields["Total"] = total_match.group(1)

    return fields


def validate_invoice_total(fields):
    """Check whether known invoice amounts explain the total."""

    def to_number(value):
        if value is None:
            return None

        try:
            return float(value.replace(",", ""))
        except (ValueError, AttributeError):
            return None

    subtotal = to_number(fields.get("Subtotal"))
    discount = to_number(fields.get("Discount"))
    shipping = to_number(fields.get("Shipping"))
    tax = to_number(fields.get("Tax"))
    total = to_number(fields.get("Total"))

    if subtotal is None or total is None:
        return (
            "Needs review: subtotal or total is missing, "
            "so the calculation cannot be checked."
        )

    # Do not assume a missing discount or shipping charge is zero.
    # A missing value is treated as zero only when it is not present
    # in the invoice layout; we'll improve this distinction later.
    expected_total = subtotal

    if discount is not None:
        expected_total -= discount

    if shipping is not None:
        expected_total += shipping

    if tax is not None:
        expected_total += tax

    difference = round(total - expected_total, 2)

    if abs(difference) <= 0.02:
        return (
            "Calculation matches the extracted amounts. "
            "No separate tax amount was identified."
            if tax is None
            else "Calculation matches the extracted amounts."
        )

    return (
        f"Needs review: the total differs from the calculated "
        f"amount by ${difference:,.2f}. Check for missing charges, "
        "taxes, discounts, or extraction errors."
    )


# Page settings
st.set_page_config(
    page_title="K&B Solutions | Invoice Extractor",
    page_icon="🧾",
    layout="wide"
)
# INITIALIZE DATABASE AND DEMO ACCOUNT

if os.environ.get("LOCAL_PREVIEW") != "true":

    try:
        initialize_user_table()
        initialize_session_table()
        create_demo_user()
        initialize_invoice_table()

    except Exception:
        st.error(
            "The application could not connect to its database. "
            "Please try again later."
        )
        st.stop()


# AUTHENTICATION
# PERSISTENT LOGIN

st.session_state.setdefault("authenticated", False)

session_token = st.query_params.get("s")

if not st.session_state["authenticated"] and session_token:
    saved_username = user_for_login_session(session_token)

    if saved_username:
        st.session_state["authenticated"] = True
        st.session_state["username"] = saved_username
        st.session_state["session_token"] = session_token

        saved_page = st.query_params.get("page", "Upload Invoices")

        if saved_page not in ["Upload Invoices", "Results", "Dashboard"]:
            saved_page = "Upload Invoices"

        st.session_state["current_page"] = saved_page

    else:
        st.query_params.clear()
        st.query_params["login"] = "1"


# PUBLIC LANDING PAGE
# Shown to anyone who is not logged in. The app itself stays behind the
# login below. A visitor who asks for an app page directly (?page=... or
# ?login) is sent straight to the login form instead of the landing page.

def render_landing_page():
    st.markdown(
        """
        <style>
        @import url('https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600;700&display=swap');
        .kb-landing, .kb-landing * { font-family: 'DM Sans', sans-serif; }
        .kb-landing { max-width: 980px; margin: 0 auto; color: #123B5D; }
        .kb-mast { display: flex; align-items: center; gap: 12px; }
        .kb-mast .m1 { font-size: 46px; font-weight: 700; letter-spacing: -2px; }
        .kb-mast .m2 { font-size: 38px; color: #2878A8; }
        .kb-mast .m3 { font-size: 30px; font-weight: 500; letter-spacing: 2px; }
        .kb-rule { display: flex; flex-direction: column; gap: 4px; margin: 6px 0 10px; }
        .kb-rule div { width: 100%; }
        .kb-tag { color: #526477; font-size: 14px; letter-spacing: 2px; font-weight: 600; }
        .kb-hero { margin: 46px 0 12px; }
        .kb-hero h1 { font-size: 50px; line-height: 1.05; font-weight: 700; margin: 0 0 16px; color: #123B5D; }
        .kb-hero p { font-size: 20px; line-height: 1.5; color: #2E4A63; max-width: 760px; margin: 0; }
        .kb-for { margin: 26px 0 30px; padding: 14px 18px; border-left: 4px solid #2878A8;
                  background: #FFFFFF; border-radius: 6px; font-size: 17px; color: #2E4A63; }
        .kb-for b { color: #123B5D; }
        .kb-benefits { display: grid; grid-template-columns: repeat(3, 1fr); gap: 16px; margin-bottom: 30px; }
        .kb-card { background: #FFFFFF; border: 1px solid #D5E4EC; border-radius: 10px; padding: 20px; }
        .kb-card h3 { font-size: 19px; margin: 0 0 8px; color: #123B5D; }
        .kb-card p { font-size: 15.5px; line-height: 1.5; margin: 0; color: #2E4A63; }
        .kb-num { font-size: 13px; font-weight: 700; color: #2878A8; letter-spacing: 1.5px; margin-bottom: 6px; }
        .kb-foot { color: #6B7F92; font-size: 13px; margin-top: 34px; }
        @media (max-width: 800px) {
            .kb-benefits { grid-template-columns: 1fr; }
            .kb-hero h1 { font-size: 36px; }
        }
        </style>

        <div class="kb-landing">
          <div class="kb-mast">
            <span class="m1">K&amp;B</span><span class="m2">|</span><span class="m3">Solutions</span>
          </div>
          <div class="kb-rule">
            <div style="height:4px;background:#123B5D;"></div>
            <div style="height:3px;background:#2878A8;"></div>
            <div style="height:2px;background:#8FC5DF;"></div>
          </div>
          <div class="kb-tag">INVOICE EXTRACTOR</div>

          <div class="kb-hero">
            <h1>Every invoice, read for you.</h1>
            <p>Upload your PDF invoices and get the vendor, invoice number, date, subtotal,
            tax and total for each one, in a single table you can review and correct.</p>
          </div>

          <div class="kb-for">
            <b>Built for CellMax</b> — a clearer way to organize invoices, review vendor spending, and keep track of monthly expenses.
          </div>

          <div class="kb-benefits">
            <div class="kb-card">
              <div class="kb-num">01</div>
              <h3>Minutes, not an afternoon</h3>
              <p>In our test, 10 invoices took 1 minute 57 seconds with the tool,
              compared with 15 minutes 54 seconds by hand.</p>
            </div>
            <div class="kb-card">
              <div class="kb-num">02</div>
              <h3>It tells you when it isn't sure</h3>
              <p>Missing or doubtful values are flagged for review instead of being
              guessed, and every total is checked against its parts.</p>
            </div>
            <div class="kb-card">
              <div class="kb-num">03</div>
              <h3>See where the money goes</h3>
              <p>Your saved invoices add up to spending by vendor and by month,
              on one dashboard.</p>
            </div>
          </div>
        </div>
        """,
        unsafe_allow_html=True
    )

    cta_col1, cta_col2, cta_col3 = st.columns([1, 1, 1])
    with cta_col2:
        if st.button("Log in", type="primary", use_container_width=True, key="landing_login"):
            st.session_state["show_login"] = True
            st.rerun()

    st.markdown(
        "<div class='kb-landing'><div class='kb-foot'>K&amp;B Solutions · MMIS 6299 · "
        "Georgia College &amp; State University · All invoice data shown in the app is fictional.</div></div>",
        unsafe_allow_html=True
    )


if not st.session_state["authenticated"]:

    asked_for_app_page = ("page" in st.query_params) or ("login" in st.query_params)

    if not st.session_state.get("show_login") and not asked_for_app_page:
        render_landing_page()
        st.stop()

    login_col1, login_col2, login_col3 = st.columns([1, 1.2, 1])

    with login_col2:

        with st.container(border=True):

            st.markdown(
                "<h2 style='color:#123B5D; text-align:center;'>"
                "K&B | Solutions</h2>",
                unsafe_allow_html=True
            )

            st.markdown(
                "<h3 style='color:#123B5D; text-align:center;'>"
                "Welcome Back</h3>",
                unsafe_allow_html=True
            )

            st.markdown(
                "<p style='color:#526477; text-align:center;'>"
                "Invoice Extractor Login</p>",
                unsafe_allow_html=True
            )

            with st.form("login_form"):

                username = st.text_input("Username")
                password = st.text_input("Password", type="password")

                login_submitted = st.form_submit_button(
                    "Log In",
                    use_container_width=True
                )

            if login_submitted:
                try:
                    if authenticate_user(username.strip(), password):
                        logged_in_username = username.strip()
                        token = create_login_session(logged_in_username)

                        st.session_state["authenticated"] = True
                        st.session_state["username"] = logged_in_username
                        st.session_state["session_token"] = token

                        st.query_params.clear()
                        st.query_params["s"] = token
                        st.query_params["page"] = "Upload Invoices"

                        st.rerun()
                    else:
                        st.error("Incorrect username or password.")

                except Exception:
                    st.error(
                        "Unable to connect to the login service. "
                        "Please try again."
                    )

            if st.button("← Back to home", use_container_width=True, key="back_home"):
                st.session_state["show_login"] = False
                st.query_params.clear()
                st.rerun()

    st.stop()


# LOGOUT BUTTON

top_col1, top_col2 = st.columns([5, 1])

with top_col2:
    if st.button("Log Out", use_container_width=True):
        token = st.session_state.get("session_token") or st.query_params.get("s")
        end_login_session(token)

        st.session_state["authenticated"] = False
        st.session_state.pop("username", None)
        st.session_state.pop("session_token", None)
        st.session_state["current_page"] = "Upload Invoices"
        st.session_state["show_login"] = False

        st.query_params.clear()
        st.rerun()

# Page navigation
if "current_page" not in st.session_state:
    saved_page = st.query_params.get("page", "Upload Invoices")

    if saved_page not in ["Upload Invoices", "Results", "Dashboard"]:
        saved_page = "Upload Invoices"

    st.session_state["current_page"] = saved_page

if "all_invoice_results" not in st.session_state:
    st.session_state["all_invoice_results"] = []

# Company and application heading
st.markdown(
    """
    <style>
    @import url('https://fonts.googleapis.com/css2?family=DM+Sans:wght@500;600;700&display=swap');
   
    .kb-brand {
        font-family: 'DM Sans', sans-serif;
        display: flex;
        align-items: center;
        gap: 12px;
        color: #123B5D;
        margin-bottom: 7px;
    }

    .kb-main {
        font-size: 60px;
        font-weight: 700;
        letter-spacing: -2px;
    }

    .kb-divider {
        font-size: 50px;
        font-weight: 400;
        color: #2878A8;
        line-height: 1;
        display: flex;
        align-items: center;
    }

    .kb-solutions {
        font-size: 40px;
        font-weight: 500;
        letter-spacing: 2px;
    }

    .block-container {
        padding-top: 3.5rem !important;
    }
    </style>

    <div class="kb-brand">
        <span class="kb-main">K&B</span>
        <span class="kb-divider">|</span>
        <span class="kb-solutions">Solutions</span>
    </div>

    <div style="display: flex; flex-direction: column; gap: 4px; margin-bottom: 12px;">
        <div style="height: 4px; background-color: #123B5D; width: 100%;"></div>
        <div style="height: 3px; background-color: #2878A8; width: 100%;"></div>
        <div style="height: 2px; background-color: #8FC5DF; width: 100%;"></div>
    </div>

    <div style="color: #526477; font-size: 15px; letter-spacing: 2px; font-weight: 600;">
        INVOICE EXTRACTOR
    </div>
    """,
    unsafe_allow_html=True
)

st.divider()

# Page navigation bar
page_col1, page_col2, page_col3 = st.columns(3)

with page_col1:
    if st.button(
        "1. Upload Invoices",
        use_container_width=True,
        type="primary" if st.session_state["current_page"] == "Upload Invoices" else "secondary"
    ):
        st.session_state["current_page"] = "Upload Invoices"
        st.query_params["page"] = "Upload Invoices"
        st.rerun()

with page_col2:
    if st.button(
        "2. Results",
        use_container_width=True,
        type="primary" if st.session_state["current_page"] == "Results" else "secondary"
    ):
        st.session_state["current_page"] = "Results"
        st.query_params["page"] = "Results"
        st.rerun()

with page_col3:
    if st.button(
        "3. Dashboard",
        use_container_width=True,
        type="primary" if st.session_state["current_page"] == "Dashboard" else "secondary"
    ):
        st.session_state["current_page"] = "Dashboard"
        st.query_params["page"] = "Dashboard"
        st.rerun()

st.divider()

# UPLOAD PAGE
if st.session_state["current_page"] == "Upload Invoices":

    # Introduction section
    st.markdown(
        """
        <div style="margin-top: -20px;">
            <h2 style="
                color: #123B5D;
                font-size: 35px;
                font-weight: 700;
                margin: 0 0 6px 0;
                padding: 0;
            ">
                Extract Invoice Information
            </h2>
            <p style="
                color: #526477;
                font-size: 20px;
                margin: 0 0 24px 0;
                padding: 0;
            ">
                Upload your PDF invoices to organize key invoice information
                in one easy-to-review table.
            </p>
        </div>
        """,
        unsafe_allow_html=True
    )

    # Instructions for users
    st.markdown(
        """
    <div style="
        background-color: #FFFFFF;
        border: 2px solid #2878A8;
        border-radius: 10px;
        padding: 12px 20px;
        margin: 10px 0 16px 0;
        color: #526477;
        font-size: 20px;
        line-height: 1.9;
    ">
        <h3 style="
            display: flex;
            align-items: center;
            gap: 9px;
            color: #123B5D;
            font-size: 28px;
            font-weight: 700;
            margin: 0 0 4px 0;
        ">
            <span style="
                display: inline-flex;
                align-items: center;
                justify-content: center;
                width: 25px;
                height: 25px;
                border-radius: 50%;
                background-color: #2878A8;
                color: #FFFFFF;
                font-size: 15px;
                font-weight: 700;
            ">i</span>
            Before You Upload
        </h3>
        <div style="padding-left: 34px;">
            <p style="margin: 0 0 6px 0;">• Upload PDF files only.</p>
            <p style="margin: 0 0 6px 0;">• Upload up to 20 invoices per batch.</p>
            <p style="margin: 0 0 6px 0;">• Invoices must contain readable text.</p>
            <p style="margin: 0;">• Extracted information will be available for review, including warnings for missing or unclear values.</p>
        </div>
    </div>
    """,
        unsafe_allow_html=True
    )

    # PDF upload area

    st.markdown(
        """
        <h3 style="
            color: #123B5D;
            font-size: 34px;
            font-weight: 700;
            margin: 10px 0 5px 0;
        ">Upload Your Invoices</h3>
        """,
        unsafe_allow_html=True
    )

    # Style the actual Streamlit upload box
    st.markdown(
        """
        <style>
        /* Main upload box */
        [data-testid="stFileUploader"] section {
            background-color: #DCECF5;
            border: 2px solid #123B5D;
            border-radius: 12px;
            padding: 6px 20px;
            display: flex;
            flex-direction: column;
            align-items: center;
            justify-content: center;
            text-align: center;
        }

        /* Hide built-in upload button and instructions */
        [data-testid="stFileUploader"] section button,
        [data-testid="stFileUploader"] section small {
            display: none !important;
        }

        /* Remove positioning from internal elements */
        [data-testid="stFileUploader"] section > div {
            width: 100%;
            display: flex;
            flex-direction: column;
            align-items: center;
            justify-content: center;
            text-align: center;
        }

        /* Cloud icon */
        [data-testid="stFileUploader"] section::before {
            content: "☁";
            display: block;
            color: #2878A8;
            font-size: 60px;
            text-align: center;
            width: 100%;
            margin-bottom: 0px;
        }

        /* Upload instructions */
        [data-testid="stFileUploader"] section::after {
            content: "Choose one or more invoices\A Select up to 20 files + maximum file size 200 MB per file.";
            display: block;
            white-space: pre-line;
            color: #123B5D;
            font-family: "DM Sans", "Trebuchet MS", sans-serif;
            font-size: 18px;
            font-weight: 500;
            line-height: 1.8;
            text-align: center;
            width: 100%;
            margin-top: 0px;
        }
        /* Reduce empty space inside uploader */
        [data-testid="stFileUploader"] section {
            gap: 0px !important;
            min-height: 0px !important;
        }

        /* Remove extra space around internal uploader elements */
        [data-testid="stFileUploader"] section > div {
            margin: 0px !important;
            padding: 0px !important;
            min-height: 0px !important;
        }

        /* Tighten space around the cloud */
        [data-testid="stFileUploader"] section::before {
            margin-bottom: 0px !important;
        }

        /* Tighten space around the instructions */
        [data-testid="stFileUploader"] section::after {
            margin-top: 0px !important;
        }
        
        /* Extract Invoices button styling */
        .st-key-extract_invoices button {
            background-color: #123B5D !important;
            color: #FFFFFF !important;
            border: 2px solid #123B5D !important;
            width: 100% !important;
            min-height: 58px !important;
            font-size: 18px !important;
            font-weight: 700 !important;
            border-radius: 8px !important;
        }

        .st-key-extract_invoices button:hover {
            background-color: #2878A8 !important;
            border-color: #2878A8 !important;
            color: #FFFFFF !important;
        }
        </style>
        """,
        unsafe_allow_html=True
    )

    uploaded_files = st.file_uploader(
        "",
        type=["pdf"],
        accept_multiple_files=True,
        label_visibility="collapsed",
    )

    # Show selected files
    if uploaded_files:
        if len(uploaded_files) > 20:
            st.error(
                "You selected more than 20 files. "
                "Please upload no more than 20 invoices at a time."
            )
        else:
            st.info(
                f"{len(uploaded_files)} invoices selected and ready to process."
            )


            if st.button(
                "Extract Invoices",
                use_container_width=True,
                type="primary",
                key="extract_invoices"
            ):
                all_invoice_results = []
                import fitz

                for uploaded_file in uploaded_files:
                    st.divider()
                    st.subheader(f"Testing: {uploaded_file.name}")

                    try:
                        pdf_bytes = uploaded_file.getvalue()

                        with fitz.open(
                            stream=pdf_bytes,
                            filetype="pdf"
                        ) as pdf_document:

                            # Extract all pages for the technical details section
                            extracted_text = "\n".join(
                                page.get_text()
                                for page in pdf_document
                            )

                            # Use only the first page to identify invoice details
                            first_page_text = pdf_document[0].get_text()
                            # TEMPORARY: Display extracted text for troubleshooting
                            with st.expander("View Extracted PDF Text"):
                                st.text(extracted_text)

                        if extracted_text.strip():
                            st.success("PDF text read successfully!")

                            
                            fields = extract_invoice_fields(extracted_text)
                            validation_message = validate_invoice_total(fields)

                            # Identify fields that still need review
                            missing_fields = [
                                field_name
                                for field_name, value in fields.items()
                                if value is None
                            ]

                            review_status = (
                                "Needs Review: " + ", ".join(missing_fields)
                                if missing_fields
                                else "Ready for Review"
                            )

                            # Display missing values clearly in the combined table
                            display_fields = {
                                field_name: value if value is not None else "Needs review"
                                for field_name, value in fields.items()
                            }

                            all_invoice_results.append({
                                "Source PDF": uploaded_file.name,
                                **display_fields,
                                "Review Status": review_status,
                                "Calculation Check": validation_message,
                            })

                        
                            st.subheader("Total Calculation Check")
                            st.info(validation_message)

                        
                            with st.expander("Technical Details — View Extracted PDF Text"):
                                st.text_area(
                                    "Raw PDF text",
                                    extracted_text,
                                    height=200,
                                    key=f"raw_text_{uploaded_file.name}",
                                )

                        else:
                            st.warning(
                                "No readable text was found. "
                                "This may be a scanned or image-only PDF."
                            )

                    except Exception as error:
                        st.error(
                            f"Could not read this PDF: {error}"
                        )

                st.session_state["all_invoice_results"] = all_invoice_results
                st.session_state["debug_invoice_text"] = extracted_text
                st.session_state["current_page"] = "Results"
                st.query_params["page"] = "Results"
                st.rerun()                          

    else:
        st.caption("No invoices selected yet.")


# RESULTS PAGE
if st.session_state["current_page"] == "Results":
    # Display saved invoice results outside the Test PDF button
    if st.session_state.get("all_invoice_results"):
        st.divider()
        st.header("Combined Invoice Results")

        results_df = pd.DataFrame(
            st.session_state["all_invoice_results"]
        )

        st.write("### Edit Extracted Invoice Information")

        # TEMPORARY: Display extracted PDF text for troubleshooting
        if st.session_state.get("debug_invoice_text"):
            with st.expander("View Extracted PDF Text"):
                st.text(st.session_state["debug_invoice_text"])

        edited_df = st.data_editor(
            results_df,
            use_container_width=True,
            hide_index=True,
            disabled=[
                "Source PDF",
                "Review Status",
                "Calculation Check"
            ],
            num_rows="fixed",
            key="invoice_editor"
        )

        st.caption(
            "Review flagged fields before relying on extracted values."
        )

        st.write("### Save to Invoice Records")
        st.caption(
            "When the fields look right, save them. Saved invoices feed the dashboard. "
            "An invoice already on record (same vendor and invoice number) is not saved twice."
        )

        if st.button("Save Invoices", type="primary", key="save_invoices"):
            try:
                saved, duplicates, skipped = save_invoices(
                    edited_df.to_dict("records"),
                    st.session_state.get("username", "unknown")
                )

                message = f"Saved {saved} invoice(s)."
                if duplicates:
                    message += f" {duplicates} duplicate(s) caught and not saved again."
                if skipped:
                    message += f" {skipped} skipped: vendor or invoice number is missing."

                st.success(message)

            except Exception:
                st.error("The invoices could not be saved. Please try again.")

    else:
        st.info("No results yet. Upload invoices on page 1 first.")


# DASHBOARD PAGE
# Reads the saved invoices live from MySQL every time the page is shown.

CHARTER_QUESTION = "How much is the business spending, and with which vendors, each month?"

if st.session_state["current_page"] == "Dashboard":
    
    # ONE-TIME DATABASE CLEANUP
    if not st.session_state.get("_2012_cleanup_done", False):
        connection = get_database_connection()

        try:
            with connection.cursor() as cursor:
                cursor.execute("""
                    DELETE FROM invoices
                    WHERE YEAR(invoice_date) = 2012
                """)
                deleted_count = cursor.rowcount

            connection.commit()
            st.session_state["_2012_cleanup_done"] = True
            st.success(f"Removed {deleted_count} invoices dated in 2012.")

        finally:
            connection.close()
    st.header("Spending Dashboard")
    st.markdown(f"**Charter question:** {CHARTER_QUESTION}")

    try:
        invoices = load_saved_invoices()
    except Exception:
        st.error("The saved invoices could not be loaded. Please try again.")
        st.stop()

    if invoices.empty:
        st.info("No invoices have been saved yet. Extract invoices and click Save Invoices on the Results page.")
        st.stop()

    for column in ("subtotal", "discount", "shipping", "tax", "total"):
        invoices[column] = pd.to_numeric(invoices[column], errors="coerce")

    invoices["invoice_date"] = pd.to_datetime(invoices["invoice_date"], errors="coerce")
    invoices["Month"] = invoices["invoice_date"].dt.to_period("M").astype(str)
    invoices.loc[invoices["invoice_date"].isna(), "Month"] = "No date"

    total_spend = invoices["total"].sum()
    missing_total_count = int(invoices["total"].isna().sum())
    needing_review = int(invoices["needs_review"].sum())
    duplicates_caught = int(invoices["duplicate_attempts"].sum())

    kpi1, kpi2, kpi3, kpi4 = st.columns(4)
    kpi1.metric("Total spend", f"${total_spend:,.2f}")
    kpi2.metric("Invoices saved", f"{len(invoices)}")
    kpi3.metric("Need review", f"{needing_review}")
    kpi4.metric("Duplicate attempts recorded", f"{duplicates_caught}")

    if missing_total_count > 0:
        st.caption(
            f"{missing_total_count} saved invoice(s) have no recorded total. "
            "These invoices are excluded from the spending totals."
        )

    by_vendor = (
        invoices.groupby("vendor", as_index=False)["total"].sum()
        .sort_values("total", ascending=False)
    )
    top_vendor = by_vendor.iloc[0]
    share = top_vendor["total"] / total_spend * 100 if total_spend else 0

    dated = invoices[invoices["Month"] != "No date"]
    by_month = dated.groupby("Month", as_index=False)["total"].sum().sort_values("Month")

    answer = (
        f"Across {len(invoices)} saved invoices the business has spent **${total_spend:,.2f}** "
        f"with **{invoices['vendor'].nunique()} vendors**. The largest is **{top_vendor['vendor']}** "
        f"at ${top_vendor['total']:,.2f} ({share:.0f}% of spend)."
    )

    if missing_total_count > 0:
        answer += (
            f" {missing_total_count} invoice(s) have no recorded total "
            "and are excluded from this spending calculation."
        )

    if not by_month.empty:
        peak = by_month.loc[by_month["total"].idxmax()]
        answer += f" The highest month was **{peak['Month']}** at ${peak['total']:,.2f}."

    st.markdown(f"**Answer:** {answer}")

    chart1, chart2 = st.columns(2)

    with chart1:
        st.subheader("Spend by vendor")
        st.bar_chart(by_vendor.set_index("vendor")["total"], horizontal=True)

    with chart2:
        st.subheader("Spend by month")
        if by_month.empty:
            st.caption("No saved invoice has a readable date yet.")
        else:
            st.bar_chart(by_month.set_index("Month")["total"])

    st.subheader("Invoices needing review")
    review_rows = invoices[invoices["needs_review"] == 1]
    if review_rows.empty:
        st.caption("Every saved invoice has all six required fields.")
    else:
        st.dataframe(
            review_rows[["vendor", "invoice_number", "invoice_date_text", "total", "review_fields"]]
            .rename(columns={
                "vendor": "Vendor", "invoice_number": "Invoice Number",
                "invoice_date_text": "Date", "total": "Total", "review_fields": "Missing fields"
            }),
            hide_index=True, use_container_width=True
        )

    st.subheader("Duplicates caught")
    dup_rows = invoices[invoices["duplicate_attempts"] > 0]
    if dup_rows.empty:
        st.caption("No invoice has been uploaded twice.")
    else:
        st.dataframe(
            dup_rows[["vendor", "invoice_number", "total", "duplicate_attempts"]]
            .rename(columns={
                "vendor": "Vendor", "invoice_number": "Invoice Number",
                "total": "Total", "duplicate_attempts": "Times re-uploaded"
            }),
            hide_index=True, use_container_width=True
        )