import os
import re
import ipaddress
import json
import hashlib
import logging
import urllib.request
import urllib.error

from datetime import datetime, timezone
from functools import wraps
from getpass import getpass
from zoneinfo import ZoneInfo
from urllib.parse import urlsplit, urlencode

import pandas as pd
import joblib

from dotenv import load_dotenv

from flask import (
    Flask,
    render_template,
    request,
    jsonify,
    redirect,
    url_for,
    flash,
    session
)

from flask_wtf.csrf import CSRFProtect
from flask_bcrypt import Bcrypt

from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

from pymongo import DESCENDING
from pymongo.errors import DuplicateKeyError
from bson import ObjectId

from database import (
    db,
    users_collection,
    scan_history_collection
)

from feature_extraction import extract_url_features


# ==========================================
# APPLICATION CONFIGURATION
# ==========================================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

load_dotenv(os.path.join(BASE_DIR, ".env"))

MODEL_PATH = os.path.join(
    BASE_DIR, "models", "phishing_model.pkl"
)

HISTORY_PATH = os.path.join(
    BASE_DIR, "scan_history.json"
)

app = Flask(__name__)

app.config.update(
    SECRET_KEY=os.getenv("FLASK_SECRET_KEY"),
    MAX_CONTENT_LENGTH=16 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.getenv(
        "COOKIE_SECURE", "false"
    ).lower() == "true"
)

if not app.config["SECRET_KEY"]:
    raise RuntimeError(
        "FLASK_SECRET_KEY is missing from the .env file."
    )


# ==========================================
# LOGGING
# ==========================================

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s"
)


# ==========================================
# SECURITY PROTECTION
# ==========================================

csrf = CSRFProtect(app)
bcrypt = Bcrypt(app)

# Enforce unique email addresses at the database level.
users_collection.create_index("email", unique=True)

limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=[
        "200 per day",
        "50 per hour"
    ],
    storage_uri="memory://"
)


# ==========================================
# MACHINE LEARNING MODEL
# ==========================================

if not os.path.exists(MODEL_PATH):
    raise FileNotFoundError(
        "Phishing detection model not found."
    )

model = joblib.load(MODEL_PATH)

FEATURE_COLUMNS = [
    "url_length",
    "has_ip_address",
    "dot_count",
    "https_flag",
    "url_entropy",
    "token_count",
    "subdomain_count",
    "query_param_count",
    "tld_length",
    "path_length",
    "has_hyphen_in_domain",
    "number_of_digits",
    "tld_popularity",
    "suspicious_file_extension",
    "domain_name_length",
    "percentage_numeric_chars"
]

if not hasattr(model, "feature_names_in_"):
    raise RuntimeError(
        "The loaded model does not contain feature names."
    )

if list(model.feature_names_in_) != FEATURE_COLUMNS:
    raise RuntimeError(
        "Model features do not match backend feature columns."
    )

if list(model.classes_) != [0, 1]:
    raise RuntimeError(
        "Unexpected model classes. Expected [0, 1]."
    )


# ==========================================
# GOOGLE SAFE BROWSING CONFIGURATION
# ==========================================

GOOGLE_SAFE_BROWSING_API_KEY = os.getenv(
    "GOOGLE_SAFE_BROWSING_API_KEY"
)

GOOGLE_SAFE_BROWSING_URL = (
    "https://safebrowsing.googleapis.com/v4/threatMatches:find"
)


# ==========================================
# URL VALIDATION
# ==========================================

def validate_url(url):

    if not isinstance(url, str):
        raise ValueError("URL must be text.")

    url = url.strip()

    if not url:
        raise ValueError("Please enter a URL.")

    if len(url) > 2048:
        raise ValueError("URL is too long.")

    if re.search(r"[\s\x00-\x1f\x7f]", url):
        raise ValueError("URL contains invalid characters.")

    if not re.match(
        r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url
    ):
        url = "https://" + url

    try:

        parsed = urlsplit(url)

        if parsed.scheme.lower() not in ("http", "https"):
            raise ValueError(
                "Only HTTP and HTTPS URLs are supported."
            )

        hostname = parsed.hostname

        if not hostname:
            raise ValueError(
                "Please enter a valid domain name."
            )

        if parsed.username or parsed.password:
            raise ValueError(
                "URLs containing embedded credentials are not supported."
            )

        port = parsed.port

        if port is not None and not 1 <= port <= 65535:
            raise ValueError("Invalid port number.")

        try:

            ipaddress.ip_address(hostname)

        except ValueError:

            hostname = hostname.rstrip(".")

            try:
                ascii_hostname = hostname.encode(
                    "idna"
                ).decode("ascii")

            except UnicodeError:
                raise ValueError("Invalid domain name.")

            if len(ascii_hostname) > 253:
                raise ValueError("Domain name is too long.")

            labels = ascii_hostname.split(".")

            if len(labels) < 2:
                raise ValueError(
                    "Please enter a complete domain name."
                )

            for label in labels:

                if (
                    not label
                    or len(label) > 63
                    or not re.fullmatch(
                        r"[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?",
                        label
                    )
                ):
                    raise ValueError("Invalid domain name.")

        return url

    except ValueError as error:

        if str(error):
            raise

        raise ValueError("Invalid URL format.")

    except Exception:

        raise ValueError("Invalid URL format.")


# ==========================================
# GOOGLE SAFE BROWSING API
# ==========================================

def check_google_safe_browsing(url):

    if not GOOGLE_SAFE_BROWSING_API_KEY:

        return {
            "status": "Not checked",
            "message": "Google Safe Browsing API key is not configured.",
            "threat_types": []
        }

    try:

        params = urlencode({
            "key": GOOGLE_SAFE_BROWSING_API_KEY
        })

        api_url = GOOGLE_SAFE_BROWSING_URL + "?" + params

        request_data = {
            "client": {
                "clientId": "PhishGuardAI",
                "clientVersion": "1.0"
            },
            "threatInfo": {
                "threatTypes": [
                    "MALWARE",
                    "SOCIAL_ENGINEERING",
                    "UNWANTED_SOFTWARE",
                    "POTENTIALLY_HARMFUL_APPLICATION"
                ],
                "platformTypes": [
                    "ANY_PLATFORM"
                ],
                "threatEntryTypes": [
                    "URL"
                ],
                "threatEntries": [
                    {
                        "url": url
                    }
                ]
            }
        }

        request_body = json.dumps(
            request_data
        ).encode("utf-8")

        api_request = urllib.request.Request(
            api_url,
            data=request_body,
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json"
            },
            method="POST"
        )

        with urllib.request.urlopen(
            api_request,
            timeout=10
        ) as response:

            response_data = json.loads(
                response.read().decode("utf-8")
            )

        matches = response_data.get("matches", [])

        if matches:

            threat_types = sorted({
                match.get("threatType", "UNKNOWN")
                for match in matches
            })

            return {
                "status": "Known unsafe match",
                "message": (
                    "Google Safe Browsing identified "
                    "this URL as a known threat."
                ),
                "threat_types": threat_types
            }

        return {
            "status": "No known match",
            "message": (
                "Google Safe Browsing found no known "
                "threat match for this URL."
            ),
            "threat_types": []
        }

    except urllib.error.HTTPError as error:

        error_details = error.read().decode(
            "utf-8",
            errors="replace"
        )

        app.logger.error(
            "Google Safe Browsing HTTP error: %s - %s",
            error.code,
            error_details
        )

        return {
            "status": "Service unavailable",
            "message": "Google Safe Browsing check failed.",
            "threat_types": []
        }

    except Exception:

        app.logger.exception(
            "Google Safe Browsing request failed."
        )

        return {
            "status": "Service unavailable",
            "message": "Google Safe Browsing check failed.",
            "threat_types": []
        }


# ==========================================
# AUTHENTICATION AND ROLE MANAGEMENT
# ==========================================

ADMIN_EMAIL = os.getenv("ADMIN_EMAIL", "").strip().lower()


def current_user():
    """Return the signed-in user's MongoDB record, if available."""
    user_id = session.get("user_id")
    if not user_id:
        return None

    try:
        user = users_collection.find_one({"_id": ObjectId(user_id)})
    except Exception:
        user = None

    if not user:
        session.clear()
        return None

    return user


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not current_user():
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        user = current_user()
        if not user:
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login"))
        if user.get("role") != "admin":
            return ("Access denied. Administrator privileges required.", 403)
        return view(*args, **kwargs)
    return wrapped


def active_user_id():
    user = current_user()
    return str(user["_id"]) if user else None


@app.route("/register", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])
def register():
    if current_user():
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not username or len(username) > 50:
            flash("Enter a username containing 1 to 50 characters.", "danger")
        elif not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email):
            flash("Enter a valid email address.", "danger")
        elif len(password.encode("utf-8")) < 8 or len(password.encode("utf-8")) > 72:
            flash("Password must be at least 8 characters and no more than 72 UTF-8 bytes.", "danger")
        elif password != confirm_password:
            flash("Passwords do not match.", "danger")
        else:
            try:
                users_collection.insert_one({
                    "username": username,
                    "email": email,
                    "password_hash": bcrypt.generate_password_hash(password).decode("utf-8"),
                    "role": "user",
                    "created_at": datetime.now(timezone.utc).isoformat(),
                    "is_active": True
                })
                flash("Registration successful. Please log in.", "success")
                return redirect(url_for("login"))
            except DuplicateKeyError:
                flash("An account with this email already exists.", "danger")
            except Exception:
                app.logger.exception("User registration failed.")
                flash("Unable to create your account right now.", "danger")

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])
def login():
    if current_user():
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        user = users_collection.find_one({"email": email})

        if (
            user
            and user.get("is_active", True)
            and user.get("password_hash")
            and bcrypt.check_password_hash(user["password_hash"], password)
        ):
            session.clear()
            session["user_id"] = str(user["_id"])
            session["username"] = user.get("username", "User")
            session["role"] = user.get("role", "user")
            session["email"] = user.get("email", "")
            return redirect(url_for("dashboard"))

        flash("Invalid email or password.", "danger")

    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("login"))


@app.cli.command("create-admin")
def create_admin():
    """Create or promote the explicitly configured ADMIN_EMAIL account."""
    if not ADMIN_EMAIL:
        raise RuntimeError("Set ADMIN_EMAIL in .env before creating the admin account.")

    email = input(f"Admin email [{ADMIN_EMAIL}]: ").strip().lower() or ADMIN_EMAIL
    if email != ADMIN_EMAIL:
        raise RuntimeError("The email must exactly match the configured ADMIN_EMAIL.")

    password = getpass("Admin password (hidden): ")
    confirmation = getpass("Confirm admin password (hidden): ")
    if password != confirmation:
        raise RuntimeError("Passwords do not match.")
    if len(password.encode("utf-8")) < 8 or len(password.encode("utf-8")) > 72:
        raise RuntimeError("Password must be at least 8 characters and no more than 72 UTF-8 bytes.")

    username = input("Admin username: ").strip() or "Administrator"
    users_collection.update_one(
        {"email": ADMIN_EMAIL},
        {"$set": {
            "username": username,
            "email": ADMIN_EMAIL,
            "password_hash": bcrypt.generate_password_hash(password).decode("utf-8"),
            "role": "admin",
            "is_active": True
        }, "$setOnInsert": {"created_at": datetime.now(timezone.utc).isoformat()}},
        upsert=True
    )
    print("Admin account created or updated successfully.")


# ==========================================
# LEGACY HISTORY MIGRATION
# ==========================================

migration_collection = db["app_metadata"]


def migrate_legacy_history():

    migration_key = "json_history_migration_v1"

    migration_status = migration_collection.find_one(
        {"_id": migration_key}
    )

    if migration_status:
        return

    if not os.path.exists(HISTORY_PATH):

        migration_collection.update_one(
            {"_id": migration_key},
            {
                "$setOnInsert": {
                    "completed_at": datetime.now(
                        timezone.utc
                    ).isoformat(),
                    "migrated_records": 0
                }
            },
            upsert=True
        )

        return

    try:

        with open(
            HISTORY_PATH,
            "r",
            encoding="utf-8"
        ) as file:

            records = json.load(file)

        if not isinstance(records, list):
            raise ValueError(
                "Invalid legacy history format."
            )

        migrated_count = 0

        for index, record in enumerate(records):

            if not isinstance(record, dict):
                continue

            record_copy = dict(record)

            record_copy.pop("_id", None)

            record_string = json.dumps(
                record_copy,
                sort_keys=True,
                default=str
            )

            record_hash = hashlib.sha256(
                record_string.encode("utf-8")
            ).hexdigest()

            legacy_id = f"legacy_{index}_{record_hash}"

            record_copy["_id"] = legacy_id

            scan_history_collection.replace_one(
                {"_id": legacy_id},
                record_copy,
                upsert=True
            )

            migrated_count += 1

        migration_collection.update_one(
            {"_id": migration_key},
            {
                "$setOnInsert": {
                    "completed_at": datetime.now(
                        timezone.utc
                    ).isoformat(),
                    "migrated_records": migrated_count
                }
            },
            upsert=True
        )

        app.logger.info(
            "History migration completed: %s records",
            migrated_count
        )

    except Exception:

        app.logger.exception(
            "Legacy history migration failed."
        )

        raise


# ==========================================
# MONGODB HISTORY
# ==========================================

def load_history(user_id=None, is_admin=False):

    migrate_legacy_history()

    # Records created before account support have no user_id and remain
    # visible only to administrators, never to ordinary accounts.
    query = {} if is_admin else {"user_id": user_id}

    records = list(
        scan_history_collection.find(query).sort(
            "timestamp",
            DESCENDING
        )
    )

    for record in records:
        record.pop("_id", None)

    return records


def save_history_record(result, user_id=None):

    record = dict(result)
    record["user_id"] = user_id
    scan_history_collection.insert_one(record)


# ==========================================
# URL ANALYSIS ENGINE
# ==========================================

def analyze_url(url):

    url = validate_url(url)

    features = extract_url_features(url)

    missing_features = [
        column for column in FEATURE_COLUMNS
        if column not in features
    ]

    if missing_features:
        raise ValueError(
            "URL feature extraction is incomplete."
        )

    input_data = pd.DataFrame(
        [[features[column] for column in FEATURE_COLUMNS]],
        columns=FEATURE_COLUMNS
    )

    if input_data.isnull().any().any():
        raise ValueError(
            "Invalid URL feature values."
        )

    prediction = int(
        model.predict(input_data)[0]
    )

    probabilities = model.predict_proba(input_data)[0]

    class_index = list(model.classes_).index(prediction)

    confidence = float(
        probabilities[class_index] * 100
    )

    if prediction == 0:

        prediction_label = "Phishing"
        risk_level = "High Risk"

    elif prediction == 1:

        prediction_label = "Legitimate"
        risk_level = "Lower Risk"

    else:

        raise ValueError(
            "Unexpected model prediction."
        )

    google_result = check_google_safe_browsing(url)

    result = {
        "url": url,
        "prediction": prediction_label,
        "class_id": prediction,
        "risk_level": risk_level,
        "confidence": round(confidence, 2),
        "google_safe_browsing": google_result,
        "timestamp": datetime.now(
            timezone.utc
        ).isoformat()
    }

    return result


# ==========================================
# DASHBOARD
# ==========================================

@app.route("/")
@login_required
def dashboard():

    user = current_user()
    records = load_history(
        user_id=str(user["_id"]),
        is_admin=user.get("role") == "admin"
    )

    total = len(records)

    phishing = sum(
        1 for item in records
        if item.get("prediction") == "Phishing"
    )

    legitimate = sum(
        1 for item in records
        if item.get("prediction") == "Legitimate"
    )

    stats = {
        "total": total,
        "phishing": phishing,
        "legitimate": legitimate
    }

    return render_template(
        "dashboard.html",
        stats=stats,
        recent_scans=records[:5]
    )


# ==========================================
# URL SCANNER
# ==========================================

@app.route("/scanner", methods=["GET", "POST"])
@login_required
@limiter.limit("20 per minute", methods=["POST"])
def scanner():

    result = None
    error = None
    scanned_url = ""

    if request.method == "POST":

        scanned_url = request.form.get("url", "")

        try:

            result = analyze_url(scanned_url)

            save_history_record(result, user_id=active_user_id())

        except ValueError as error_message:

            error = str(error_message)

        except Exception:

            app.logger.exception(
                "URL scanning failed."
            )

            error = (
                "Unable to scan this URL. Please try again."
            )

    return render_template(
        "scanner.html",
        result=result,
        error=error,
        scanned_url=scanned_url
    )


# ==========================================
# SCAN HISTORY
# ==========================================

@app.route("/history")
@login_required
def history():

    user = current_user()
    records = load_history(
        user_id=str(user["_id"]),
        is_admin=user.get("role") == "admin"
    )

    search_query = request.args.get(
        "search",
        ""
    ).strip().lower()

    filter_type = request.args.get(
        "type",
        "all"
    )

    filtered_records = records

    if search_query:

        filtered_records = [
            item for item in filtered_records
            if search_query in str(
                item.get("url", "")
            ).lower()
        ]

    if filter_type in ("Phishing", "Legitimate"):

        filtered_records = [
            item for item in filtered_records
            if item.get("prediction") == filter_type
        ]

    is_admin = user.get("role") == "admin"

    # For administrators, resolve each scan's user_id to its username.
    # This also supports scans created before username display was added.
    if is_admin:
        user_object_ids = []
        for item in filtered_records:
            stored_user_id = item.get("user_id")
            if stored_user_id:
                try:
                    user_object_ids.append(ObjectId(str(stored_user_id)))
                except Exception:
                    continue

        usernames_by_id = {}
        if user_object_ids:
            for account in users_collection.find(
                {"_id": {"$in": user_object_ids}},
                {"username": 1}
            ):
                usernames_by_id[str(account["_id"])] = account.get("username", "Unknown")

        for item in filtered_records:
            item["display_username"] = usernames_by_id.get(
                str(item.get("user_id", "")),
                "Unknown"
            )

    # Convert UTC timestamps to IST for display only

    for item in filtered_records:

        timestamp = item.get("timestamp", "")

        try:

            if isinstance(timestamp, datetime):

                parsed_timestamp = timestamp

            elif isinstance(timestamp, str):

                parsed_timestamp = datetime.fromisoformat(
                    timestamp.replace("Z", "+00:00")
                )

            else:

                raise ValueError("Invalid timestamp format.")

            # Treat timestamps without timezone information as UTC

            if parsed_timestamp.tzinfo is None:

                parsed_timestamp = parsed_timestamp.replace(
                    tzinfo=timezone.utc
                )

            # Convert UTC to Indian Standard Time

            item["display_timestamp"] = (
                parsed_timestamp
                .astimezone(ZoneInfo("Asia/Kolkata"))
                .strftime("%d-%m-%Y %I:%M:%S %p")
            )

        except (ValueError, TypeError, AttributeError):

            item["display_timestamp"] = str(timestamp)

    return render_template(
        "history.html",
        records=filtered_records,
        search_query=search_query,
        filter_type=filter_type,
        is_admin=is_admin
    )


# ==========================================
# THREAT ANALYSIS
# ==========================================

@app.route("/analysis")
@login_required
def analysis():

    user = current_user()
    records = load_history(
        user_id=str(user["_id"]),
        is_admin=user.get("role") == "admin"
    )

    total = len(records)

    phishing = sum(
        1 for item in records
        if item.get("prediction") == "Phishing"
    )

    legitimate = sum(
        1 for item in records
        if item.get("prediction") == "Legitimate"
    )

    phishing_percentage = (
        round(phishing / total * 100, 2)
        if total else 0
    )

    legitimate_percentage = (
        round(legitimate / total * 100, 2)
        if total else 0
    )

    stats = {
        "total": total,
        "phishing": phishing,
        "legitimate": legitimate,
        "phishing_percentage": phishing_percentage,
        "legitimate_percentage": legitimate_percentage
    }

    return render_template(
        "analysis.html",
        stats=stats
    )


# ==========================================
# THREAT INTELLIGENCE
# ==========================================

@app.route("/intelligence")
@login_required
def intelligence():

    threat_categories = [
        {
            "name": "Phishing",
            "severity": "High",
            "description": (
                "Fraudulent websites designed to steal "
                "login credentials and personal information."
            )
        },
        {
            "name": "URL Spoofing",
            "severity": "High",
            "description": (
                "Manipulated URLs that imitate trusted "
                "websites or organizations."
            )
        },
        {
            "name": "Typosquatting",
            "severity": "Medium",
            "description": (
                "Domains that use misspelled versions "
                "of legitimate domain names."
            )
        },
        {
            "name": "Malicious Redirects",
            "severity": "High",
            "description": (
                "URLs that redirect visitors to potentially "
                "harmful destinations."
            )
        },
        {
            "name": "Suspicious File Links",
            "severity": "Medium",
            "description": (
                "Links that point to executable or "
                "potentially dangerous file types."
            )
        }
    ]

    return render_template(
        "intelligence.html",
        threats=threat_categories
    )


# ==========================================
# API DOCUMENTATION
# ==========================================

@app.route("/api-docs")
@login_required
def api_docs():

    return render_template("api_docs.html")


# ==========================================
# REST API
# ==========================================

@app.route("/api/scan", methods=["POST"])
@csrf.exempt
@limiter.limit("10 per minute")
def api_scan():

    if not request.is_json:

        return jsonify({
            "success": False,
            "error": "Content-Type must be application/json."
        }), 415

    data = request.get_json(silent=True)

    if not isinstance(data, dict):

        return jsonify({
            "success": False,
            "error": "Invalid JSON request."
        }), 400

    url = data.get("url", "")

    if not isinstance(url, str):

        return jsonify({
            "success": False,
            "error": "URL must be a string."
        }), 400

    try:

        result = analyze_url(url)

        save_history_record(result)

        return jsonify({
            "success": True,
            "data": result
        }), 200

    except ValueError as error_message:

        return jsonify({
            "success": False,
            "error": str(error_message)
        }), 400

    except Exception:

        app.logger.exception(
            "API scanning failed."
        )

        return jsonify({
            "success": False,
            "error": "Unable to analyze the submitted URL."
        }), 500


# ==========================================
# ABOUT
# ==========================================

@app.route("/about")
@login_required
def about():

    return render_template("about.html")


# ==========================================
# ERROR HANDLING
# ==========================================

@app.errorhandler(413)
def request_too_large(error):

    return jsonify({
        "success": False,
        "error": "Request is too large."
    }), 413


@app.errorhandler(429)
def rate_limit_exceeded(error):

    return jsonify({
        "success": False,
        "error": "Too many requests. Please try again later."
    }), 429


# ==========================================
# START APPLICATION
# ==========================================

# ==========================================
# START APPLICATION
# ==========================================

if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5001,
        debug=False,
        ssl_context=(
            "certs/localhost.pem",
            "certs/localhost-key.pem"
        )
    )