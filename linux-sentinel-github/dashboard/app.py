#!/usr/bin/env python3
import signal
import os
import json
import time
import secrets
from datetime import datetime, timezone
from functools import wraps

import psutil
from flask import Flask, jsonify, render_template, request, redirect, url_for, session, flash

APP_DIR = os.path.dirname(os.path.abspath(__file__))
EVENT_LOG = os.environ.get("SENTINEL_EVENT_LOG", "/var/log/linux-sentinel/events.jsonl")
DASHBOARD_PASSWORD = os.environ.get("SENTINEL_DASHBOARD_PASSWORD", "")
SECRET_KEY = os.environ.get("SENTINEL_DASHBOARD_SECRET", "")
HOST = os.environ.get("SENTINEL_DASHBOARD_HOST", "127.0.0.1")
PORT = int(os.environ.get("SENTINEL_DASHBOARD_PORT", "8080"))
MAX_EVENTS = 500
MAX_LOG_BYTES = 5 * 1024 * 1024

app = Flask(__name__, template_folder="templates", static_folder="static")
app.secret_key = SECRET_KEY or secrets.token_hex(32)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("SENTINEL_COOKIE_SECURE", "0") == "1",
    PERMANENT_SESSION_LIFETIME=1800,
)

# Prime CPU sampling so the first API response is meaningful.
psutil.cpu_percent(interval=None)


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("authenticated"):
            if request.path.startswith("/api/"):
                return jsonify({"error": "authentication_required"}), 401
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapper


def normalize_event(obj):
    if not isinstance(obj, dict):
        return None
    event_type = obj.get("event_type") or obj.get("event") or obj.get("type") or "UNKNOWN_EVENT"
    data = obj.get("data", {})
    if not isinstance(data, dict):
        data = {"raw": data}
    timestamp = obj.get("timestamp") or obj.get("time") or obj.get("@timestamp")
    if not timestamp:
        timestamp = obj.get("created_at")
    level = str(obj.get("level") or obj.get("severity") or "").upper()
    if not level:
        name = str(event_type).upper()
        if any(x in name for x in ("DETECTION", "ANOMALY", "SUSPICIOUS", "MALWARE", "PERSISTENCE", "DELETED_EXECUTABLE")):
            level = "HIGH"
        elif "ERROR" in name or "FAILED" in name:
            level = "MEDIUM"
        else:
            level = "INFO"
    return {
        "timestamp": timestamp or "Timestamp unavailable",
        "event_type": str(event_type),
        "level": level,
        "data": data,
    }


def read_events(limit=100):
    try:
        if not os.path.isfile(EVENT_LOG):
            return [], "Event log not found"
        size = os.path.getsize(EVENT_LOG)
        with open(EVENT_LOG, "rb") as handle:
            if size > MAX_LOG_BYTES:
                handle.seek(-MAX_LOG_BYTES, os.SEEK_END)
                handle.readline()  # discard a possibly partial first line
            raw_lines = handle.readlines()
        events = []
        for raw in raw_lines[-MAX_EVENTS:]:
            try:
                parsed = json.loads(raw.decode("utf-8", errors="replace"))
                event = normalize_event(parsed)
                if event:
                    events.append(event)
            except (json.JSONDecodeError, UnicodeDecodeError):
                continue
        events.reverse()
        return events[:limit], None
    except (OSError, PermissionError) as exc:
        return [], f"Cannot read event log: {exc}"


def read_threat_events(detection_limit=200, score_limit=200):
    threat_types = {
        "RESOURCE_ANOMALY",
        "SYSTEM_RESOURCE_ANOMALY",
        "SUSPICIOUS_EXECUTABLE_PATH",
        "SUSPICIOUS_COMMAND",
        "PROCESS_SPAWN_ANOMALY",
        "DELETED_EXECUTABLE",
        "PERSISTENCE_CREATED",
        "PERSISTENCE_MODIFIED",
        "PERSISTENCE_DELETED",
        "YARA_DETECTION",
        "CLAMAV_DETECTION",
    }

    detections = []
    score_events = []
    max_bytes = 20 * 1024 * 1024
    chunk_size = 64 * 1024

    try:
        if not os.path.isfile(EVENT_LOG):
            return [], [], "Event log not found"

        file_size = os.path.getsize(EVENT_LOG)
        min_position = max(0, file_size - max_bytes)
        position = file_size
        buffer = b""

        def process_line(raw):
            try:
                parsed = json.loads(raw.decode("utf-8", errors="replace"))
                event = normalize_event(parsed)

                if not event:
                    return

                event_type = event["event_type"]

                if event_type in threat_types:
                    if len(detections) < detection_limit:
                        detections.append(event)

                elif event_type == "THREAT_SCORE_UPDATED":
                    if len(score_events) < score_limit:
                        score_events.append(event)

            except (json.JSONDecodeError, UnicodeDecodeError, TypeError):
                pass

        with open(EVENT_LOG, "rb") as handle:
            while position > min_position:
                chunk_start = max(min_position, position - chunk_size)
                handle.seek(chunk_start)
                chunk = handle.read(position - chunk_start)
                position = chunk_start

                buffer = chunk + buffer
                lines = buffer.split(b"\n")
                buffer = lines[0]

                for raw in reversed(lines[1:]):
                    process_line(raw)

                if (
                    len(detections) >= detection_limit
                    and len(score_events) >= score_limit
                ):
                    break

        if position == 0 and buffer:
            process_line(buffer)

        return detections, score_events, None

    except OSError as exc:
        return [], [], f"Cannot read event log: {exc}"

def system_snapshot():
    vm = psutil.virtual_memory()
    disk = psutil.disk_usage("/")
    net = psutil.net_io_counters()
    boot = datetime.fromtimestamp(psutil.boot_time(), tz=timezone.utc).astimezone()
    return {
        "hostname": __import__("socket").gethostname(),
        "time": datetime.now().astimezone().isoformat(timespec="seconds"),
        "uptime_seconds": max(0, int(time.time() - psutil.boot_time())),
        "cpu_percent": psutil.cpu_percent(interval=0.15),
        "memory_percent": vm.percent,
        "memory_used": vm.used,
        "memory_total": vm.total,
        "disk_percent": disk.percent,
        "disk_used": disk.used,
        "disk_total": disk.total,
        "network_sent": net.bytes_sent,
        "network_recv": net.bytes_recv,
        "boot_time": boot.isoformat(timespec="seconds"),
    }


def process_snapshot(limit=100):
    rows = []
    for proc in psutil.process_iter(["pid", "ppid", "name", "username", "status", "memory_percent", "cpu_percent"]):
        try:
            info = proc.info
            rows.append({
                "pid": info.get("pid"),
                "ppid": info.get("ppid"),
                "create_time": proc.create_time(),
                "name": info.get("name") or "",
                "user": info.get("username") or "",
                "status": info.get("status") or "",
                "cpu_percent": round(info.get("cpu_percent") or 0, 1),
                "memory_percent": round(info.get("memory_percent") or 0, 1),
            })
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    rows.sort(key=lambda item: (item["cpu_percent"], item["memory_percent"]), reverse=True)
    return rows[:limit]


@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["Cache-Control"] = "no-store"
    return response


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        supplied = request.form.get("password", "")
        if DASHBOARD_PASSWORD and secrets.compare_digest(supplied, DASHBOARD_PASSWORD):
            session.clear()
            session["authenticated"] = True
            session.permanent = True
            session["csrf"] = secrets.token_urlsafe(24)
            return redirect(url_for("index"))
        flash("Password salah atau password belum dikonfigurasi.", "error")
    return render_template("login.html")


@app.post("/logout")
@login_required
def logout():
    token = request.form.get("csrf", "")
    if not secrets.compare_digest(token, session.get("csrf", "")):
        return "Invalid CSRF token", 400
    session.clear()
    return redirect(url_for("login"))


@app.get("/")
@login_required
def index():
    return render_template("index.html", csrf=session.get("csrf", ""))


@app.get("/api/overview")
@login_required
def api_overview():
    events, error = read_events(200)
    counts = {}
    for event in events:
        counts[event["level"]] = counts.get(event["level"], 0) + 1
    return jsonify({
        "system": system_snapshot(),
        "process_count": len(psutil.pids()),
        "recent_event_count": len(events),
        "event_levels": counts,
        "log_error": error,
    })


@app.get("/api/events")
@login_required
def api_events():
    try:
        limit = min(max(int(request.args.get("limit", "100")), 1), 200)
    except ValueError:
        limit = 100
    events, error = read_events(limit)
    return jsonify({"events": events, "error": error})

@app.get("/api/malware")
@login_required
def api_malware():
    events, error = read_events(200)

    scan_types = {
        "MALWARE_SCAN_STARTED",
        "MALWARE_SCAN_COMPLETED",
        "MALWARE_SCAN_ERROR",
        "YARA_DETECTION",
        "CLAMAV_DETECTION",
    }

    scan_events = [
        event for event in events
        if event.get("event_type") in scan_types
    ]

    yara_count = sum(
        1 for event in scan_events
        if event.get("event_type") == "YARA_DETECTION"
    )

    clamav_count = sum(
        1 for event in scan_events
        if event.get("event_type") == "CLAMAV_DETECTION"
    )

    scan_count = sum(
        1 for event in scan_events
        if event.get("event_type") in {
            "MALWARE_SCAN_STARTED",
            "MALWARE_SCAN_COMPLETED",
            "MALWARE_SCAN_ERROR",
        }
    )

    return jsonify({
        "yara_count": yara_count,
        "clamav_count": clamav_count,
        "scan_count": scan_count,
        "events": scan_events,
        "error": error,
    })

@app.get("/api/processes")
@login_required
def api_processes():
    return jsonify({"processes": process_snapshot()})



@app.post("/api/processes/kill")
@login_required
def api_kill_process():
    # Validasi CSRF
    token = request.headers.get("X-CSRF-Token", "")
    expected = session.get("csrf", "")

    if not expected or not secrets.compare_digest(token, expected):
        return jsonify({"error": "Invalid CSRF token"}), 403

    # Validasi input
    payload = request.get_json(silent=True) or {}

    try:
        pid = int(payload.get("pid"))
        expected_create_time = float(payload.get("create_time"))
    except (TypeError, ValueError):
        return jsonify({"error": "Invalid PID or process identity"}), 400

    if pid <= 1 or expected_create_time <= 0:
        return jsonify({"error": "Invalid process identity"}), 400

    try:
        target = psutil.Process(pid)

        # Verifikasi identitas proses untuk mencegah PID reuse
        if abs(target.create_time() - expected_create_time) > 0.01:
            return jsonify({"error": "Process identity changed"}), 409

        # Hanya boleh menghentikan proses milik sentinelweb
        if target.uids().real != os.getuid():
            return jsonify({"error": "Only sentinelweb-owned processes can be terminated"}), 403

        # Jangan izinkan dashboard membunuh dirinya sendiri
        if target.pid == os.getpid():
            return jsonify({"error": "Dashboard process cannot be terminated"}), 403

        if target.status() == psutil.STATUS_ZOMBIE:
            return jsonify({"error": "Process is already terminated"}), 409

        process_name = target.name()

        # SIGTERM: meminta proses berhenti secara normal
        target.send_signal(signal.SIGTERM)

        # Audit log terpisah
        audit = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_type": "PROCESS_KILL_REQUESTED",
            "pid": pid,
            "process_name": process_name,
            "requested_by": session.get("authenticated"),
            "signal": "SIGTERM"
        }

        audit_path = "/var/lib/linux-sentinel-dashboard/kill_audit.jsonl"

        with open(audit_path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(audit) + "\n")

        return jsonify({
            "success": True,
            "message": f"SIGTERM sent to {process_name} (PID {pid})"
        })

    except psutil.NoSuchProcess:
        return jsonify({"error": "Process no longer exists"}), 404
    except psutil.AccessDenied:
        return jsonify({"error": "Permission denied"}), 403
    except (ProcessLookupError, PermissionError, OSError) as exc:
        return jsonify({"error": str(exc)}), 500

@app.get("/api/threats")
@login_required
def api_threats():
    detections, score_events, error = read_threat_events(
        detection_limit=200,
        score_limit=200,
    )

    score = 0
    level = "NORMAL"
    window_seconds = 600
    score_age_seconds = None
    score_stale = True

    if score_events:
        latest = score_events[0]
        score_data = latest.get("data", {})

        try:
            score = max(0, min(100, int(score_data.get("score", 0))))
            window_seconds = max(
                1, min(86400, int(score_data.get("window_seconds", 600)))
            )

            timestamp = datetime.fromisoformat(
                latest["timestamp"].replace("Z", "+00:00")
            )

            if timestamp.tzinfo is None:
                timestamp = timestamp.replace(tzinfo=timezone.utc)

            now = datetime.now(timezone.utc)
            score_age_seconds = max(
                0, int((now - timestamp.astimezone(timezone.utc)).total_seconds())
            )

            score_stale = score_age_seconds > window_seconds

            if not score_stale:
                level = str(score_data.get("level", "NORMAL")).upper()

                if level not in {"NORMAL", "LOW", "MEDIUM", "HIGH", "CRITICAL"}:
                    level = "NORMAL"
            else:
                score = 0
                level = "NORMAL"

        except (ValueError, TypeError, AttributeError):
            score = 0
            level = "NORMAL"
            score_stale = True

    level_counts = {
        "HIGH": 0,
        "CRITICAL": 0,
        "MEDIUM": 0,
    }

    for event in score_events:
        event_level = str(
            event.get("data", {}).get("level", "")
        ).upper()

        if event_level in level_counts:
            level_counts[event_level] += 1

    return jsonify({
        "score": score,
        "level": level,
        "window_seconds": window_seconds,
        "score_age_seconds": score_age_seconds,
        "score_stale": score_stale,
        "total_detections": len(detections),
        "high_critical_count": (
            level_counts["HIGH"] + level_counts["CRITICAL"]
        ),
        "medium_count": level_counts["MEDIUM"],
        "detections": detections,
        "score_history": score_events,
        "error": error,
    })

@app.get("/api/incidents")
@login_required
def api_incidents():
    events, error = read_events(200)

    if error:
        return jsonify({
            "incidents": [],
            "total": 0,
            "error": error
        })

    incidents = [
        event for event in events
        if str(event.get("level", "")).upper() in {"HIGH", "CRITICAL"}
    ]

    return jsonify({
        "incidents": incidents,
        "total": len(incidents),
        "error": None
    })

@app.get("/health")
def health():
    return jsonify({"status": "ok"})


if __name__ == "__main__":
    if not DASHBOARD_PASSWORD:
        raise SystemExit("Set SENTINEL_DASHBOARD_PASSWORD before starting the dashboard.")
    app.run(host=HOST, port=PORT, debug=False)
