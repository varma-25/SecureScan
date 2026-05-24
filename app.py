from collections import defaultdict
from datetime import datetime
from io import BytesIO
import logging
import os
from pathlib import Path
from urllib.parse import urlparse

from flask import Flask, flash, redirect, render_template, request, send_file, session, url_for
from flask_login import LoginManager, UserMixin, current_user, login_required, login_user, logout_user
from flask_sqlalchemy import SQLAlchemy
from logging.handlers import RotatingFileHandler
from sqlalchemy import inspect, or_, text
from werkzeug.security import check_password_hash, generate_password_hash

from scanner.headerscan import HeaderScanError, scan_security_headers
from scanner.portscan import PortScanError, scan_common_ports
from scanner.report_generator import generate_pdf_report
from scanner.risk_engine import calculate_security_overview
from scanner.vulnerability_scan import VulnerabilityScanError, scan_owasp_vulnerabilities


BASE_DIR = Path(__file__).resolve().parent


def _str_to_bool(value):
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


def _load_env_file():
    env_path = BASE_DIR / ".env"
    if not env_path.exists():
        return

    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue

        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key:
            os.environ.setdefault(key, value)


def _configure_logging(flask_app):
    if getattr(flask_app, "_securescan_logging_ready", False):
        return

    logs_dir = BASE_DIR / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    log_file = logs_dir / "app.log"

    log_level_name = os.getenv("LOG_LEVEL", "INFO").upper()
    log_level = getattr(logging, log_level_name, logging.INFO)
    log_format = logging.Formatter(
        "%(asctime)s | %(levelname)s | %(name)s | %(message)s"
    )

    flask_app.logger.handlers.clear()
    flask_app.logger.setLevel(log_level)
    flask_app.logger.propagate = False

    file_handler = RotatingFileHandler(
        log_file,
        maxBytes=1_048_576,
        backupCount=5,
        encoding="utf-8",
    )
    file_handler.setLevel(log_level)
    file_handler.setFormatter(log_format)

    stream_handler = logging.StreamHandler()
    stream_handler.setLevel(log_level)
    stream_handler.setFormatter(log_format)

    flask_app.logger.addHandler(file_handler)
    flask_app.logger.addHandler(stream_handler)
    flask_app._securescan_logging_ready = True
    flask_app.logger.info("SecureScan logging initialized at %s", log_file)


_load_env_file()
app = Flask(
    __name__,
    static_folder="static",
    template_folder="templates",
)
app.config["SECRET_KEY"] = os.getenv(
    "SECRET_KEY",
    "securescan-local-fallback-key",
)
app.config["SQLALCHEMY_DATABASE_URI"] = os.getenv(
    "DATABASE_URI",
    "sqlite:///securescan.db",
)
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["DEBUG"] = _str_to_bool(os.getenv("DEBUG", "False"))

_configure_logging(app)

db = SQLAlchemy(app)
login_manager = LoginManager(app)
login_manager.login_view = "login"
login_manager.login_message = "Please log in to access SecureScan."
login_manager.login_message_category = "error"


class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(255), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    scans = db.relationship("ScanHistory", back_populates="user", lazy=True)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)


class ScanHistory(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    target_url = db.Column(db.String(2048), nullable=False)
    domain = db.Column(db.String(255), nullable=False)
    security_score = db.Column(db.Integer, nullable=False)
    severity = db.Column(db.String(32), nullable=False)
    findings_count = db.Column(db.Integer, nullable=False)
    scan_date = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=True, index=True)
    user = db.relationship("User", back_populates="scans")

    @property
    def severity_class(self):
        return self.severity.lower().replace(" ", "-")


@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))


def _migrate_existing_schema():
    inspector = inspect(db.engine)
    if "scan_history" not in inspector.get_table_names():
        return

    existing_columns = {column["name"] for column in inspector.get_columns("scan_history")}
    if "user_id" not in existing_columns:
        with db.engine.begin() as connection:
            connection.execute(text("ALTER TABLE scan_history ADD COLUMN user_id INTEGER"))


with app.app_context():
    db.create_all()
    _migrate_existing_schema()
    app.logger.info("Database tables verified successfully.")


def _dashboard_context():
    return {
        "submitted_url": "",
        "scanned_url": "",
        "final_url": "",
        "status_code": None,
        "header_results": [],
        "scan_error": "",
        "scan_domain": "",
        "port_results": [],
        "port_scan_error": "",
        "vulnerability_results": [],
        "vulnerability_scan_error": "",
        "security_score": None,
        "security_severity": "",
        "security_severity_class": "",
        "findings_count": 0,
        "assessment_note": "",
        "total_scans": 0,
        "average_security_score": 0,
        "high_risk_findings": 0,
        "latest_scan_date": None,
    }


def _extract_domain_from_context(context):
    candidates = (
        context.get("scan_domain"),
        context.get("final_url"),
        context.get("scanned_url"),
        context.get("submitted_url"),
    )

    for candidate in candidates:
        if not candidate:
            continue

        parsed = urlparse(candidate if "://" in candidate else f"https://{candidate}")
        if parsed.hostname:
            return parsed.hostname

    return ""


def _save_scan_history(context, user):
    history_entry = ScanHistory(
        target_url=context["submitted_url"],
        domain=_extract_domain_from_context(context),
        security_score=context["security_score"],
        severity=context["security_severity"],
        findings_count=context["findings_count"],
        user_id=user.id,
    )
    db.session.add(history_entry)
    db.session.commit()
    app.logger.info(
        "Saved scan history for user=%s target=%s score=%s severity=%s",
        user.username,
        context["submitted_url"],
        context["security_score"],
        context["security_severity"],
    )


def _store_report_data(context):
    session["latest_scan_report"] = {
        "submitted_url": context["submitted_url"],
        "final_url": context["final_url"],
        "status_code": context["status_code"],
        "security_score": context["security_score"],
        "security_severity": context["security_severity"],
        "findings_count": context["findings_count"],
        "header_results": context["header_results"],
        "port_results": context["port_results"],
        "vulnerability_results": context["vulnerability_results"],
    }


def _next_page_or_default(default_endpoint):
    next_page = request.form.get("next", "").strip() or request.args.get("next", "")
    if next_page and next_page.startswith("/") and not urlparse(next_page).netloc:
        return next_page
    return url_for(default_endpoint)


def _build_user_analytics(user):
    history_entries = ScanHistory.query.filter_by(user_id=user.id).order_by(ScanHistory.scan_date.asc()).all()

    total_scans = len(history_entries)
    total_score = sum(entry.security_score for entry in history_entries)
    total_vulnerabilities_found = sum(entry.findings_count for entry in history_entries)
    average_security_score = round(total_score / total_scans, 1) if total_scans else 0

    risk_distribution = {
        "Low Risk": 0,
        "Medium Risk": 0,
        "High Risk": 0,
    }
    score_trend_labels = []
    score_trend_values = []
    scan_counts_by_day = defaultdict(int)

    for entry in history_entries:
        risk_distribution[entry.severity] = risk_distribution.get(entry.severity, 0) + 1
        score_trend_labels.append(entry.scan_date.strftime("%Y-%m-%d %H:%M"))
        score_trend_values.append(entry.security_score)
        scan_counts_by_day[entry.scan_date.strftime("%Y-%m-%d")] += 1

    return {
        "history_entries": list(reversed(history_entries)),
        "total_scans": total_scans,
        "average_security_score": average_security_score,
        "total_vulnerabilities_found": total_vulnerabilities_found,
        "high_risk_findings": risk_distribution["High Risk"],
        "latest_scan_date": history_entries[-1].scan_date if history_entries else None,
        "risk_distribution": risk_distribution,
        "risk_distribution_labels": list(risk_distribution.keys()),
        "risk_distribution_values": list(risk_distribution.values()),
        "score_trend_labels": score_trend_labels,
        "score_trend_values": score_trend_values,
        "scan_count_labels": list(scan_counts_by_day.keys()),
        "scan_count_values": list(scan_counts_by_day.values()),
    }


def _merge_user_dashboard_metrics(context, user):
    analytics = _build_user_analytics(user)
    context.update(
        {
            "total_scans": analytics["total_scans"],
            "average_security_score": analytics["average_security_score"],
            "high_risk_findings": analytics["high_risk_findings"],
            "latest_scan_date": analytics["latest_scan_date"],
        }
    )


@app.route("/", methods=["GET"])
def index():
    error = request.args.get("error", "")
    return render_template("index.html", error=error)


@app.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("index"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not username or not email or not password or not confirm_password:
            app.logger.warning("Registration failed due to missing fields.")
            flash("Please fill in all registration fields.", "error")
        elif password != confirm_password:
            app.logger.warning("Registration failed due to password mismatch for username=%s", username)
            flash("Passwords do not match.", "error")
        elif User.query.filter(or_(User.username == username, User.email == email)).first():
            app.logger.warning(
                "Registration blocked for duplicate credentials username=%s email=%s",
                username,
                email,
            )
            flash("That username or email is already registered.", "error")
        else:
            user = User(username=username, email=email)
            user.set_password(password)
            db.session.add(user)
            db.session.commit()
            login_user(user)
            app.logger.info("Registered new user username=%s email=%s", username, email)
            flash("Your account has been created and you are now logged in.", "success")
            return redirect(url_for("index"))

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("index"))

    if request.method == "POST":
        username = request.form.get("username")
        password = request.form.get("password")

        if not username or not password:
            app.logger.warning("Login failed due to missing required fields.")
            flash("Please fill in all required fields.", "error")
            return redirect(url_for("login"))

        username = username.strip()

        if not username:
            app.logger.warning("Login failed due to blank required fields.")
            flash("Please fill in all required fields.", "error")
            return redirect(url_for("login"))

        user = User.query.filter(
            (User.username == username) | (User.email == username)
        ).first()

        if user and check_password_hash(user.password_hash, password):
            login_user(user)
            app.logger.info("Login successful for user=%s", user.username)
            flash("Logged in successfully.", "success")
            return redirect(_next_page_or_default("index"))

        app.logger.warning("Login failed for username_or_email=%s", username)
        flash("Invalid username/email or password.", "error")

    return render_template("login.html")


@app.route("/logout", methods=["GET"])
@login_required
def logout():
    app.logger.info("Logout for user=%s", current_user.username)
    logout_user()
    session.pop("latest_scan_report", None)
    flash("You have been logged out.", "success")
    return redirect(url_for("index"))


@app.route("/scan", methods=["POST"])
@login_required
def scan_url():
    url = request.form.get("url")
    submitted_url = url.strip() if url else ""

    if not submitted_url:
        app.logger.warning("Empty scan request received for user=%s", current_user.username)
        flash("Please enter a URL before scanning.", "error")
        return redirect(url_for("index"))

    context = _dashboard_context()
    context["submitted_url"] = submitted_url

    try:
        header_scan_result = scan_security_headers(submitted_url)
    except HeaderScanError as error:
        app.logger.warning(
            "Header scan issue for user=%s target=%s: %s",
            current_user.username,
            submitted_url,
            error,
        )
        context["scan_error"] = str(error)
    else:
        context.update(
            {
                "submitted_url": header_scan_result["submitted_url"],
                "scanned_url": header_scan_result["scanned_url"],
                "final_url": header_scan_result["final_url"],
                "status_code": header_scan_result["status_code"],
                "header_results": header_scan_result["results"],
            }
        )

    try:
        port_scan_result = scan_common_ports(submitted_url)
    except PortScanError as error:
        app.logger.warning(
            "Port scan issue for user=%s target=%s: %s",
            current_user.username,
            submitted_url,
            error,
        )
        context["port_scan_error"] = str(error)
    else:
        context.update(
            {
                "scan_domain": port_scan_result["domain"],
                "port_results": port_scan_result["results"],
            }
        )

    try:
        vulnerability_scan_result = scan_owasp_vulnerabilities(submitted_url)
    except VulnerabilityScanError as error:
        app.logger.warning(
            "Vulnerability scan issue for user=%s target=%s: %s",
            current_user.username,
            submitted_url,
            error,
        )
        context["vulnerability_scan_error"] = str(error)
    else:
        context.update(
            {
                "scanned_url": context["scanned_url"] or vulnerability_scan_result["scanned_url"],
                "final_url": context["final_url"] or vulnerability_scan_result["final_url"],
                "status_code": context["status_code"] or vulnerability_scan_result["status_code"],
                "vulnerability_results": vulnerability_scan_result["results"],
            }
        )

    if context["header_results"] or context["port_results"] or context["vulnerability_results"]:
        overview = calculate_security_overview(
            context["header_results"],
            context["port_results"],
            context["vulnerability_results"],
        )
        context.update(
            {
                "security_score": overview["score"],
                "security_severity": overview["severity"],
                "security_severity_class": overview["severity_class"],
                "findings_count": overview["findings_count"],
            }
        )

        if context["scan_error"] or context["port_scan_error"] or context["vulnerability_scan_error"]:
            context["assessment_note"] = "Score calculated from the scan results that were available."
    elif context["scan_error"] or context["port_scan_error"] or context["vulnerability_scan_error"]:
        context["assessment_note"] = "Security score could not be calculated because no scan results were available."

    if context["security_score"] is not None:
        _save_scan_history(context, current_user)
        _store_report_data(context)
        app.logger.info(
            "Completed scan for user=%s target=%s score=%s findings=%s",
            current_user.username,
            context["submitted_url"],
            context["security_score"],
            context["findings_count"],
        )
    else:
        app.logger.warning(
            "No complete scan results available for user=%s target=%s",
            current_user.username,
            submitted_url,
        )
        session.pop("latest_scan_report", None)

    _merge_user_dashboard_metrics(context, current_user)

    return render_template("dashboard.html", **context)


@app.route("/dashboard", methods=["GET"])
@login_required
def dashboard():
    context = _dashboard_context()
    _merge_user_dashboard_metrics(context, current_user)
    return render_template("dashboard.html", **context)


@app.route("/history", methods=["GET"])
@login_required
def history():
    history_entries = ScanHistory.query.filter_by(user_id=current_user.id).order_by(ScanHistory.scan_date.desc()).all()
    return render_template("history.html", history_entries=history_entries)


@app.route("/download-report", methods=["GET"])
@login_required
def download_report():
    report_data = session.get("latest_scan_report")
    if not report_data:
        app.logger.warning("Report download requested without prior scan by user=%s", current_user.username)
        return redirect(url_for("index", error="Run a scan before downloading a PDF report."))

    pdf_bytes = generate_pdf_report(report_data)
    parsed = urlparse(report_data["submitted_url"] if "://" in report_data["submitted_url"] else f"https://{report_data['submitted_url']}")
    safe_name = (parsed.hostname or "scan-report").replace(".", "-")
    app.logger.info(
        "PDF report downloaded by user=%s target=%s",
        current_user.username,
        report_data["submitted_url"],
    )

    return send_file(
        BytesIO(pdf_bytes),
        as_attachment=True,
        download_name=f"securescan-{safe_name}.pdf",
        mimetype="application/pdf",
    )


@app.route("/analytics", methods=["GET"])
@login_required
def analytics():
    analytics_data = _build_user_analytics(current_user)
    return render_template("analytics.html", **analytics_data)


@app.errorhandler(404)
def not_found(error):
    app.logger.warning("404 Not Found path=%s", request.path)
    return render_template("404.html"), 404


@app.errorhandler(500)
def internal_server_error(error):
    db.session.rollback()
    app.logger.error("500 Server Error path=%s details=%s", request.path, error, exc_info=True)
    return render_template("500.html"), 500


if __name__ == "__main__":
    app.run(
        host=os.getenv("HOST", "0.0.0.0"),
        port=int(os.getenv("PORT", "5000")),
        debug=app.config["DEBUG"],
    )
