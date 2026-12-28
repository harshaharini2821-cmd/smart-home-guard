
from flask import (
    Flask, render_template, request, redirect,
    session, flash, Response
)
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime, timedelta
from functools import wraps
import sqlite3
import csv
import io
from ai_model import detect_threat

app = Flask(__name__)
app.secret_key = "smartguard_secret_key_change_later"

DATABASE = "database.db"
DATE_FORMAT = "%Y-%m-%d %H:%M:%S"


# ---------------- DATABASE ----------------

def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn


def log_activity(conn, activity, details):
    conn.execute("""
        INSERT INTO audit_logs (activity, details, created_at)
        VALUES (?, ?, ?)
    """, (
        activity,
        details,
        datetime.now().strftime(DATE_FORMAT)
    ))


def create_database():
    conn = get_db()

    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            role TEXT DEFAULT 'Owner'
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            activity TEXT,
            details TEXT,
            created_at TEXT
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS detection_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            detected_by TEXT,
            status TEXT NOT NULL,
            severity TEXT NOT NULL,
            anomaly_score REAL,
            failed_attempts INTEGER,
            requests_per_minute INTEGER,
            unusual_hour INTEGER,
            unknown_device INTEGER,
            critical_device_access INTEGER,
            detected_at TEXT NOT NULL
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS devices (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            category TEXT,
            status TEXT DEFAULT 'Online',
            security_status TEXT DEFAULT 'Secure'
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS guest_access (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            guest_name TEXT NOT NULL,
            guest_email TEXT NOT NULL,
            granted_by TEXT,
            granted_at TEXT,
            expires_at TEXT,
            scope TEXT DEFAULT 'Internet Only',
            status TEXT DEFAULT 'Active'
        )
    """)

    # Guest table migration
    columns = [
        row["name"]
        for row in conn.execute(
            "PRAGMA table_info(guest_access)"
        ).fetchall()
    ]

    if "starts_at" not in columns:
        conn.execute(
            "ALTER TABLE guest_access ADD COLUMN starts_at TEXT"
        )

    conn.execute("""
        UPDATE guest_access
        SET starts_at = granted_at
        WHERE starts_at IS NULL OR starts_at = ''
    """)

    # Connected Homes table
    conn.execute("""
        CREATE TABLE IF NOT EXISTS connected_homes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            home_name TEXT NOT NULL,
            location TEXT NOT NULL,
            owner_name TEXT NOT NULL,
            status TEXT DEFAULT 'Online'
        )
    """)

    # Sample devices
    count = conn.execute(
        "SELECT COUNT(*) AS total FROM devices"
    ).fetchone()["total"]

    if count == 0:
        conn.executemany("""
            INSERT INTO devices
            (name, category, status, security_status)
            VALUES (?, ?, ?, ?)
        """, [
            ("Smart Camera", "Security", "Online", "Secure"),
            ("Smart Door Lock", "Security", "Online", "Secure"),
            ("Smart Fan", "Appliance", "Online", "Secure"),
            ("Smart Light", "Appliance", "Online", "Secure"),
            ("Wi-Fi Router", "Network", "Online", "Secure")
        ])

    # Sample connected homes
    home_count = conn.execute(
        "SELECT COUNT(*) AS total FROM connected_homes"
    ).fetchone()["total"]

    if home_count == 0:
        conn.executemany("""
            INSERT INTO connected_homes
            (home_name, location, owner_name, status)
            VALUES (?, ?, ?, ?)
        """, [
            ("Main Home", "Chennai", "Owner", "Online"),
            ("Second Home", "Coimbatore", "Admin", "Online"),
            ("Family Home", "Madurai", "Owner", "Offline")
        ])

    conn.commit()
    conn.close()


# ---------------- ACCESS CONTROL ----------------

def login_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            return redirect("/login")
        return function(*args, **kwargs)
    return wrapper


def owner_admin_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            return redirect("/login")

        if session.get("role") not in ["Owner", "Admin"]:
            return "Access denied. Owner/Admin only.", 403

        return function(*args, **kwargs)
    return wrapper


# ---------------- GUEST STATUS AUTOMATION ----------------

def update_guest_statuses(conn):
    now = datetime.now()

    guests = conn.execute("""
        SELECT * FROM guest_access
        WHERE status IN ('Pending', 'Active')
    """).fetchall()

    for guest in guests:
        start_value = guest["starts_at"] or guest["granted_at"]
        expiry_value = guest["expires_at"]

        if not start_value or not expiry_value:
            continue

        try:
            start_time = datetime.strptime(start_value, DATE_FORMAT)
            expiry_time = datetime.strptime(expiry_value, DATE_FORMAT)
        except (ValueError, TypeError):
            continue

        old_status = guest["status"]

        if now >= expiry_time:
            new_status = "Expired"
        elif now < start_time:
            new_status = "Pending"
        else:
            new_status = "Active"

        if new_status != old_status:
            conn.execute("""
                UPDATE guest_access
                SET status = ?
                WHERE id = ?
            """, (new_status, guest["id"]))

            log_activity(
                conn,
                "Guest Status Changed",
                f"{guest['guest_name']} changed from "
                f"{old_status} to {new_status}."
            )

    conn.commit()


# ---------------- HOME ----------------

@app.route("/")
def home():
    if "user_id" in session:
        return redirect("/dashboard")
    return redirect("/login")


# ---------------- REGISTER ----------------

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not name or not email or not password:
            flash("Please fill all fields.")
            return redirect("/register")

        conn = get_db()

        existing = conn.execute(
            "SELECT id FROM users WHERE email = ?",
            (email,)
        ).fetchone()

        if existing:
            conn.close()
            flash("Email already registered.")
            return redirect("/register")

        user_count = conn.execute(
            "SELECT COUNT(*) AS total FROM users"
        ).fetchone()["total"]

        role = "Owner" if user_count == 0 else "Guest"

        hashed_password = generate_password_hash(password)

        conn.execute("""
            INSERT INTO users (name, email, password, role)
            VALUES (?, ?, ?, ?)
        """, (name, email, hashed_password, role))

        log_activity(
            conn,
            "User Registered",
            f"{name} registered with role {role}."
        )

        conn.commit()
        conn.close()

        flash("Registration successful. Please login.")
        return redirect("/login")

    return render_template("register.html")


# ---------------- LOGIN ----------------

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        conn = get_db()

        user = conn.execute(
            "SELECT * FROM users WHERE email = ?",
            (email,)
        ).fetchone()

        conn.close()

        if user and check_password_hash(user["password"], password):
            session["user_id"] = user["id"]
            session["name"] = user["name"]
            session["role"] = user["role"]

            return redirect("/dashboard")

        flash("Invalid email or password.")
        return redirect("/login")

    return render_template("login.html")


# ---------------- DASHBOARD ----------------
@app.route("/dashboard")
@login_required
def dashboard():
    conn = get_db()

    update_guest_statuses(conn)

    device_count = conn.execute(
        "SELECT COUNT(*) AS total FROM devices"
    ).fetchone()["total"]

    online_count = conn.execute("""
        SELECT COUNT(*) AS total
        FROM devices WHERE status = 'Online'
    """).fetchone()["total"]

    guest_count = conn.execute("""
        SELECT COUNT(*) AS total
        FROM guest_access WHERE status = 'Active'
    """).fetchone()["total"]

    alert_count = conn.execute("""
        SELECT COUNT(*) AS total
        FROM audit_logs
        WHERE activity = 'Denied Guest Access Attempt'
    """).fetchone()["total"]

    conn.close()

    return render_template(
        "dashboard.html",
        device_count=device_count,
        online_count=online_count,
        guest_count=guest_count,
        alert_count=alert_count,
        name=session.get("name"),
        role=session.get("role")
    )
# ---------------- DEVICE MONITORING ----------------

@app.route("/devices")
@login_required
def devices():
    conn = get_db()

    all_devices = conn.execute(
        "SELECT * FROM devices ORDER BY id"
    ).fetchall()

    conn.close()

    return render_template("devices.html", devices=all_devices)


@app.route("/device/<int:device_id>/toggle")
@owner_admin_required
def toggle_device(device_id):
    conn = get_db()

    device = conn.execute(
        "SELECT * FROM devices WHERE id = ?",
        (device_id,)
    ).fetchone()

    if device:
        new_status = (
            "Offline" if device["status"] == "Online" else "Online"
        )

        conn.execute("""
            UPDATE devices
            SET status = ?
            WHERE id = ?
        """, (new_status, device_id))

        log_activity(
            conn,
            "Device Status Changed",
            f"{device['name']} changed to {new_status}."
        )

    conn.commit()
    conn.close()

    return redirect("/devices")


# ---------------- GUEST ACCESS ----------------

@app.route("/guests", methods=["GET", "POST"])
@owner_admin_required
def guests():
    conn = get_db()

    if request.method == "POST":
        guest_name = request.form.get("guest_name", "").strip()
        guest_email = request.form.get("guest_email", "").strip().lower()
        duration = request.form.get("duration", "")

        now = datetime.now()
        starts_at = now
        expires_at = None

        if not guest_name or not guest_email:
            conn.close()
            flash("Please enter guest name and email.")
            return redirect("/guests")

        if duration == "one_day":
            expires_at = now + timedelta(days=1)

        elif duration == "two_days":
            expires_at = now + timedelta(days=2)

        elif duration == "one_week":
            expires_at = now + timedelta(days=7)

        elif duration == "custom":
            start_text = request.form.get("starts_at", "")
            expiry_text = request.form.get("expires_at", "")

            try:
                starts_at = datetime.strptime(
                    start_text, "%Y-%m-%dT%H:%M"
                )
                expires_at = datetime.strptime(
                    expiry_text, "%Y-%m-%dT%H:%M"
                )
            except ValueError:
                conn.close()
                flash("Please enter valid custom dates and times.")
                return redirect("/guests")

            if starts_at < now:
                conn.close()
                flash("Start date/time cannot be in the past.")
                return redirect("/guests")

            if expires_at <= starts_at:
                conn.close()
                flash("Expiry must be later than start date/time.")
                return redirect("/guests")

        else:
            conn.close()
            flash("Please select a valid duration.")
            return redirect("/guests")

        status = "Pending" if starts_at > now else "Active"

        conn.execute("""
            INSERT INTO guest_access (
                guest_name, guest_email, granted_by,
                granted_at, starts_at, expires_at, scope, status
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            guest_name,
            guest_email,
            session.get("name"),
            now.strftime(DATE_FORMAT),
            starts_at.strftime(DATE_FORMAT),
            expires_at.strftime(DATE_FORMAT),
            "Internet Only",
            status
        ))

        log_activity(
            conn,
            "Guest Access Granted",
            f"Guest: {guest_name}, Email: {guest_email}, "
            f"Granted by: {session.get('name')}, "
            f"Scope: Internet Only, "
            f"Start: {starts_at.strftime(DATE_FORMAT)}, "
            f"Expiry: {expires_at.strftime(DATE_FORMAT)}, "
            f"Status: {status}"
        )

        conn.commit()
        conn.close()

        flash("Guest access created successfully.")
        return redirect("/guests")

    update_guest_statuses(conn)

    guest_records = conn.execute("""
        SELECT * FROM guest_access
        ORDER BY id DESC
    """).fetchall()

    conn.close()

    return render_template("guests.html", guests=guest_records)


# ---------------- REVOKE GUEST ----------------

@app.route("/guest/<int:guest_id>/revoke")
@owner_admin_required
def revoke_guest(guest_id):
    conn = get_db()

    update_guest_statuses(conn)

    guest = conn.execute(
        "SELECT * FROM guest_access WHERE id = ?",
        (guest_id,)
    ).fetchone()

    if guest and guest["status"] in ["Active", "Pending"]:
        conn.execute("""
            UPDATE guest_access
            SET status = 'Revoked'
            WHERE id = ?
        """, (guest_id,))

        log_activity(
            conn,
            "Guest Access Revoked",
            f"{guest['guest_name']} revoked by {session.get('name')}."
        )

        flash("Guest access revoked.")

    conn.commit()
    conn.close()

    return redirect("/guests")


# ---------------- DENIED ACCESS SIMULATION ----------------

@app.route("/guest/<int:guest_id>/attempt/<device_key>")
@owner_admin_required
def guest_attempt(guest_id, device_key):
    protected_devices = {
        "camera": "Smart Camera",
        "door_lock": "Smart Door Lock",
        "router_admin": "Router Admin"
    }

    device_name = protected_devices.get(device_key)

    conn = get_db()
    update_guest_statuses(conn)

    guest = conn.execute(
        "SELECT * FROM guest_access WHERE id = ?",
        (guest_id,)
    ).fetchone()

    if not guest:
        conn.close()
        flash("Guest record not found.")
        return redirect("/guests")

    if guest["status"] != "Active":
        log_activity(
            conn,
            "Guest Access Attempt",
            f"{guest['guest_name']} attempted access while "
            f"status was {guest['status']}."
        )

        conn.commit()
        conn.close()

        flash("Guest is not currently active. Access denied.")
        return redirect("/guests")

    if device_name:
        log_activity(
            conn,
            "Denied Guest Access Attempt",
            f"Guest {guest['guest_name']} attempted {device_name}. "
            f"Internet Only permission does not allow it."
        )

        conn.commit()
        conn.close()

        flash(
            f"SECURITY ALERT: {guest['guest_name']} was denied "
            f"access to {device_name}."
        )
    else:
        conn.close()
        flash("Unknown device.")

    return redirect("/guests")


# ---------------- AI INTRUSION DETECTION ----------------

@app.route("/ai-detection", methods=["GET", "POST"])
@login_required
def ai_detection():
    result = None

    if request.method == "POST":
        try:
            failed_attempts = int(
                request.form.get("failed_attempts", "0")
            )
            requests_per_minute = int(
                request.form.get("requests_per_minute", "0")
            )
            unusual_hour = int(
                request.form.get("unusual_hour", "0")
            )
            unknown_device = int(
                request.form.get("unknown_device", "0")
            )
            critical_device_access = int(
                request.form.get("critical_device_access", "0")
            )

            if failed_attempts < 0 or requests_per_minute < 0:
                raise ValueError("Counts cannot be negative.")

            if unusual_hour not in (0, 1):
                raise ValueError("Invalid unusual-hour value.")

            if unknown_device not in (0, 1):
                raise ValueError("Invalid unknown-device value.")

            if critical_device_access not in (0, 1):
                raise ValueError("Invalid critical-device value.")

            result = detect_threat(
                failed_attempts,
                requests_per_minute,
                unusual_hour,
                unknown_device,
                critical_device_access
            )

            conn = get_db()

            conn.execute("""
                INSERT INTO detection_history (
                    detected_by, status, severity, anomaly_score,
                    failed_attempts, requests_per_minute,
                    unusual_hour, unknown_device,
                    critical_device_access, detected_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                session.get("name"),
                result["status"],
                result["severity"],
                result["anomaly_score"],
                failed_attempts,
                requests_per_minute,
                unusual_hour,
                unknown_device,
                critical_device_access,
                datetime.now().strftime(DATE_FORMAT)
            ))

            log_activity(
                conn,
                "AI Threat Detection",
                (
                    f"User: {session.get('name')}; "
                    f"Status: {result['status']}; "
                    f"Severity: {result['severity']}; "
                    f"Anomaly score: {result['anomaly_score']}"
                )
            )

            conn.commit()
            conn.close()

        except (ValueError, TypeError):
            result = {
                "status": "Invalid input",
                "severity": "Error",
                "anomaly_score": None
            }

    return render_template("ai_detection.html", result=result)


# ---------------- AI DETECTION HISTORY ----------------

@app.route("/detection-history")
@login_required
def detection_history():
    status_filter = request.args.get("status", "").strip()
    severity_filter = request.args.get("severity", "").strip()
    search = request.args.get("search", "").strip()

    query = "SELECT * FROM detection_history WHERE 1=1"
    params = []

    if status_filter in ["Normal", "Suspicious"]:
        query += " AND status = ?"
        params.append(status_filter)

    if severity_filter in ["Low", "Medium", "High"]:
        query += " AND severity = ?"
        params.append(severity_filter)

    if search:
        query += """
            AND (
                detected_by LIKE ?
                OR status LIKE ?
                OR severity LIKE ?
            )
        """
        params.extend([
            f"%{search}%",
            f"%{search}%",
            f"%{search}%"
        ])

    query += " ORDER BY id DESC"

    conn = get_db()

    records = conn.execute(query, params).fetchall()

    total = conn.execute(
        "SELECT COUNT(*) AS total FROM detection_history"
    ).fetchone()["total"]

    suspicious = conn.execute("""
        SELECT COUNT(*) AS total
        FROM detection_history
        WHERE status = 'Suspicious'
    """).fetchone()["total"]

    high_threats = conn.execute("""
        SELECT COUNT(*) AS total
        FROM detection_history
        WHERE severity = 'High'
    """).fetchone()["total"]

    conn.close()

    return render_template(
        "detection_history.html",
        records=records,
        total=total,
        suspicious=suspicious,
        high_threats=high_threats,
        status_filter=status_filter,
        severity_filter=severity_filter,
        search=search
    )


# ---------------- THREAT ALERTS ----------------

@app.route("/threat-alerts")
@owner_admin_required
def threat_alerts():
    search = request.args.get("search", "").strip().lower()
    severity_filter = request.args.get("severity", "").strip()
    source_filter = request.args.get("source", "").strip()

    conn = get_db()
    alerts = []

    detections = conn.execute("""
        SELECT * FROM detection_history
        WHERE status = 'Suspicious'
        ORDER BY id DESC
    """).fetchall()

    for item in detections:
        alerts.append({
            "source": "AI Detection",
            "severity": item["severity"],
            "status": "Suspicious",
            "details": (
                f"Suspicious activity detected. "
                f"Failed logins: {item['failed_attempts']}, "
                f"Requests/min: {item['requests_per_minute']}, "
                f"Unknown device: {item['unknown_device']}, "
                f"Critical access: {item['critical_device_access']}"
            ),
            "created_at": item["detected_at"],
            "reported_by": item["detected_by"] or "System"
        })

    denied_logs = conn.execute("""
        SELECT * FROM audit_logs
        WHERE activity = 'Denied Guest Access Attempt'
        ORDER BY id DESC
    """).fetchall()

    for item in denied_logs:
        alerts.append({
            "source": "Guest Access",
            "severity": "High",
            "status": "Blocked",
            "details": item["details"],
            "created_at": item["created_at"],
            "reported_by": "System"
        })

    conn.close()

    alerts.sort(
        key=lambda item: item["created_at"] or "",
        reverse=True
    )

    filtered_alerts = []

    for alert in alerts:
        if severity_filter and alert["severity"] != severity_filter:
            continue

        if source_filter and alert["source"] != source_filter:
            continue

        searchable_text = (
            alert["source"] + " " +
            alert["severity"] + " " +
            alert["status"] + " " +
            alert["details"] + " " +
            alert["reported_by"]
        ).lower()

        if search and search not in searchable_text:
            continue

        filtered_alerts.append(alert)

    total_alerts = len(alerts)

    high_alerts = sum(
        1 for item in alerts if item["severity"] == "High"
    )

    suspicious_alerts = sum(
        1 for item in alerts if item["status"] == "Suspicious"
    )

    blocked_alerts = sum(
        1 for item in alerts if item["status"] == "Blocked"
    )

    return render_template(
        "threat_alerts.html",
        alerts=filtered_alerts,
        total_alerts=total_alerts,
        high_alerts=high_alerts,
        suspicious_alerts=suspicious_alerts,
        blocked_alerts=blocked_alerts,
        search=search,
        severity_filter=severity_filter,
        source_filter=source_filter
    )


# ---------------- CONNECTED HOMES ----------------

@app.route("/connected-homes", methods=["GET", "POST"])
@owner_admin_required
def connected_homes():
    conn = get_db()

    if request.method == "POST":
        home_name = request.form.get("home_name", "").strip()
        location = request.form.get("location", "").strip()

        if not home_name or not location:
            conn.close()
            flash("Enter home name and location.")
            return redirect("/connected-homes")

        conn.execute("""
            INSERT INTO connected_homes
            (home_name, location, owner_name, status)
            VALUES (?, ?, ?, 'Online')
        """, (
            home_name,
            location,
            session.get("name")
        ))

        log_activity(
            conn,
            "Connected Home Added",
            f"{home_name} added by {session.get('name')}."
        )

        conn.commit()
        conn.close()

        flash("Home added successfully.")
        return redirect("/connected-homes")

    homes = conn.execute("""
        SELECT * FROM connected_homes
        ORDER BY id DESC
    """).fetchall()

    total_homes = len(homes)

    online_homes = sum(
        1 for home in homes if home["status"] == "Online"
    )

    offline_homes = total_homes - online_homes

    conn.close()

    return render_template(
        "connected_homes.html",
        homes=homes,
        total_homes=total_homes,
        online_homes=online_homes,
        offline_homes=offline_homes
    )


# ---------------- HOME STATUS TOGGLE ----------------

@app.route("/home/<int:home_id>/toggle")
@owner_admin_required
def toggle_home(home_id):
    conn = get_db()

    home = conn.execute(
        "SELECT * FROM connected_homes WHERE id = ?",
        (home_id,)
    ).fetchone()

    if home:
        new_status = (
            "Offline" if home["status"] == "Online" else "Online"
        )

        conn.execute("""
            UPDATE connected_homes
            SET status = ?
            WHERE id = ?
        """, (new_status, home_id))

        log_activity(
            conn,
            "Home Status Changed",
            f"{home['home_name']} changed to {new_status}."
        )

    conn.commit()
    conn.close()

    return redirect("/connected-homes")


# ---------------- AUDIT LOGS FILTER ----------------

def get_filtered_audit_logs():
    search = request.args.get("search", "").strip()
    activity = request.args.get("activity", "").strip()
    date = request.args.get("date", "").strip()

    query = "SELECT * FROM audit_logs WHERE 1=1"
    params = []

    if search:
        query += " AND (activity LIKE ? OR details LIKE ?)"
        params.extend([
            f"%{search}%",
            f"%{search}%"
        ])

    allowed_activities = [
        "User Registered",
        "Guest Access Granted",
        "Guest Access Revoked",
        "Guest Status Changed",
        "Guest Access Attempt",
        "Denied Guest Access Attempt",
        "Device Status Changed",
        "AI Threat Detection",
        "Connected Home Added",
        "Home Status Changed"
    ]

    if activity in allowed_activities:
        query += " AND activity = ?"
        params.append(activity)

    if date:
        try:
            datetime.strptime(date, "%Y-%m-%d")
            query += " AND DATE(created_at) = ?"
            params.append(date)
        except ValueError:
            pass

    query += " ORDER BY id DESC"

    return query, params


# ---------------- AUDIT LOGS PAGE ----------------

@app.route("/audit-logs")
@owner_admin_required
def audit_logs():
    conn = get_db()

    query, params = get_filtered_audit_logs()
    logs = conn.execute(query, params).fetchall()

    total = conn.execute(
        "SELECT COUNT(*) AS total FROM audit_logs"
    ).fetchone()["total"]

    alerts = conn.execute("""
        SELECT COUNT(*) AS total
        FROM audit_logs
        WHERE activity = 'Denied Guest Access Attempt'
    """).fetchone()["total"]

    guest_events = conn.execute("""
        SELECT COUNT(*) AS total
        FROM audit_logs
        WHERE activity IN (
            'Guest Access Granted',
            'Guest Access Revoked',
            'Guest Status Changed',
            'Guest Access Attempt',
            'Denied Guest Access Attempt'
        )
    """).fetchone()["total"]

    conn.close()

    return render_template(
        "audit_logs.html",
        logs=logs,
        total=total,
        alerts=alerts,
        guest_events=guest_events
    )


# ---------------- EXPORT AUDIT LOGS CSV ----------------

@app.route("/export-audit-logs")
@owner_admin_required
def export_audit_logs():
    conn = get_db()

    query, params = get_filtered_audit_logs()
    logs = conn.execute(query, params).fetchall()

    conn.close()

    output = io.StringIO()
    writer = csv.writer(output)

    writer.writerow([
        "ID",
        "Activity",
        "Details",
        "Date & Time"
    ])

    for log in logs:
        writer.writerow([
            log["id"],
            log["activity"],
            log["details"],
            log["created_at"]
        ])

    csv_data = "\ufeff" + output.getvalue()

    return Response(
        csv_data,
        mimetype="text/csv",
        headers={
            "Content-Disposition":
            "attachment; filename=SmartGuard_Audit_Logs.csv"
        }
    )


# ---------------- AI ANALYTICS ----------------

@app.route("/ai-analytics")
@login_required
def ai_analytics():
    conn = get_db()

    total = conn.execute(
        "SELECT COUNT(*) FROM detection_history"
    ).fetchone()[0]

    normal = conn.execute(
        "SELECT COUNT(*) FROM detection_history WHERE status='Normal'"
    ).fetchone()[0]

    suspicious = conn.execute(
        "SELECT COUNT(*) FROM detection_history WHERE status='Suspicious'"
    ).fetchone()[0]

    high = conn.execute(
        "SELECT COUNT(*) FROM detection_history WHERE severity='High'"
    ).fetchone()[0]

    medium = conn.execute(
        "SELECT COUNT(*) FROM detection_history WHERE severity='Medium'"
    ).fetchone()[0]

    low = conn.execute(
        "SELECT COUNT(*) FROM detection_history WHERE severity='Low'"
    ).fetchone()[0]

    conn.close()

    return render_template(
        "ai_analytics.html",
        total=total,
        normal=normal,
        suspicious=suspicious,
        high=high,
        medium=medium,
        low=low
    )


# ---------------- SECURITY REPORTS ----------------

@app.route("/security-reports")
@login_required
def security_reports():
    conn = get_db()

    total_users = conn.execute(
        "SELECT COUNT(*) FROM users"
    ).fetchone()[0]

    total_devices = conn.execute(
        "SELECT COUNT(*) FROM devices"
    ).fetchone()[0]

    total_guests = conn.execute(
        "SELECT COUNT(*) FROM guest_access"
    ).fetchone()[0]

    total_detections = conn.execute(
        "SELECT COUNT(*) FROM detection_history"
    ).fetchone()[0]

    suspicious = conn.execute(
        "SELECT COUNT(*) FROM detection_history WHERE status='Suspicious'"
    ).fetchone()[0]

    total_logs = conn.execute(
        "SELECT COUNT(*) FROM audit_logs"
    ).fetchone()[0]

    conn.close()

    report_date = datetime.now().strftime("%d-%m-%Y %I:%M %p")

    return render_template(
        "security_reports.html",
        total_users=total_users,
        total_devices=total_devices,
        total_guests=total_guests,
        total_detections=total_detections,
        suspicious=suspicious,
        total_logs=total_logs,
        report_date=report_date
    )


# ---------------- LOGOUT ----------------

@app.route("/logout")
def logout():
    session.clear()
    return redirect("/login")


# ---------------- START APPLICATION ----------------

if __name__ == "__main__":
    create_database()
    app.run(debug=True)
