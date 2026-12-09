from response import ResponseEngine

#Phase 5
from threat import ThreatScorer

#Phase 4
from malware import MalwareScanner

#Phase 3
from behavior import BehaviorMonitor

#!/usr/bin/env python3

import os
import sys
import time
import json
import logging
import configparser
import psutil

from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler


# ==========================================
# CONFIGURATION
# ==========================================

CONFIG_PATH = "/etc/linux-sentinel/sentinel.conf"

config = configparser.ConfigParser()
config.read(CONFIG_PATH)

INTERVAL = config.getint("monitor", "interval", fallback=5)
CONSECUTIVE = config.getint(
    "monitor", "consecutive_samples", fallback=3
)

CPU_LIMIT = config.getfloat("threshold", "cpu_percent", fallback=80)
MEMORY_LIMIT = config.getfloat(
    "threshold", "memory_percent", fallback=25
)

SYSTEM_CPU_LIMIT = config.getfloat(
    "threshold", "system_cpu_percent", fallback=90
)

SYSTEM_MEMORY_LIMIT = config.getfloat(
    "threshold", "system_memory_percent", fallback=90
)

DISK_LIMIT = config.getfloat(
    "threshold", "disk_percent", fallback=90
)

LOG_DIR = config.get(
    "logging",
    "log_directory",
    fallback="/var/log/linux-sentinel"
)

COOLDOWN = config.getint("alert", "cooldown", fallback=60)

TELEMETRY_INTERVAL = config.getint(
    "alert", "telemetry_interval", fallback=60
)


# ==========================================
# VALIDATION
# ==========================================

if INTERVAL < 1 or CONSECUTIVE < 1:
    raise ValueError("Invalid monitoring configuration")

if not (0 < CPU_LIMIT <= 1000):
    raise ValueError("Invalid process CPU threshold")

if not (0 < MEMORY_LIMIT <= 100):
    raise ValueError("Invalid process memory threshold")

if not (0 < SYSTEM_CPU_LIMIT <= 100):
    raise ValueError("Invalid system CPU threshold")

if not (0 < SYSTEM_MEMORY_LIMIT <= 100):
    raise ValueError("Invalid system memory threshold")

if not (0 < DISK_LIMIT <= 100):
    raise ValueError("Invalid disk threshold")

if COOLDOWN < 1 or TELEMETRY_INTERVAL < 1:
    raise ValueError("Invalid alert configuration")


# ==========================================
# LOGGING
# ==========================================

os.makedirs(LOG_DIR, exist_ok=True)

logger = logging.getLogger("LinuxSentinel")
logger.setLevel(logging.INFO)

if not logger.handlers:
    handler = RotatingFileHandler(
        os.path.join(LOG_DIR, "sentinel.log"),
        maxBytes=5 * 1024 * 1024,
        backupCount=3
    )

    handler.setFormatter(
        logging.Formatter(
            "%(asctime)s %(levelname)s %(message)s"
        )
    )

    logger.addHandler(handler)

EVENT_FILE = os.path.join(LOG_DIR, "events.jsonl")


# ==========================================
# STATE
# ==========================================

known_processes = {}
streaks = {}
alert_history = {}

threat_scorer = None
response_engine = None

last_telemetry = 0

previous_net = psutil.net_io_counters()
previous_disk = psutil.disk_io_counters()
previous_io_time = time.monotonic()


# ==========================================
# EVENT HANDLER
# ==========================================

def current_time():
    return datetime.now(timezone.utc).isoformat()


def write_event(event_type, data):

    event = {
        "timestamp": current_time(),
        "event_type": event_type,
        "hostname": os.uname().nodename,
        "data": data
    }

    with open(EVENT_FILE, "a", encoding="utf-8") as file:
        file.write(json.dumps(event) + "\n")

    logger.info(json.dumps(event))

    # Phase 5: Calculate Threat Score
    if threat_scorer is not None and event_type != "THREAT_SCORE_UPDATED":

        score_result = threat_scorer.process_event(
            event_type,
            data
        )

        if score_result is not None:
            write_event(
                "THREAT_SCORE_UPDATED",
                score_result
            )
            if response_engine is not None:
                response_engine.process_score(score_result)

# ==========================================
# ALERT ENGINE
# ==========================================

def check_anomaly(key, value, threshold, metadata=None):

    if value >= threshold:

        streaks[key] = streaks.get(key, 0) + 1

        if streaks[key] >= CONSECUTIVE:

            now = time.monotonic()
            previous = alert_history.get(key, 0)

            if now - previous >= COOLDOWN:

                alert_history[key] = now

                write_event(
                    "RESOURCE_ANOMALY",
                    {
                        "metric": key[-1],
                        "value": round(value, 2),
                        "threshold": threshold,
                        "consecutive_samples": streaks[key],
                        "metadata": metadata or {}
                    }
                )

    else:
        streaks[key] = 0


# ==========================================
# PROCESS MONITORING
# ==========================================

def get_process_info(proc):

    try:
        with proc.oneshot():

            return {
                "pid": proc.pid,
                "ppid": proc.ppid(),
                "name": proc.name(),
                "username": proc.username(),
                "exe": proc.exe(),
                "status": proc.status(),
                "cpu_percent": proc.cpu_percent(),
                "memory_percent": proc.memory_percent(),
                "create_time": proc.create_time()
            }

    except (
        psutil.NoSuchProcess,
        psutil.AccessDenied,
        psutil.ZombieProcess
    ):
        return None


def process_key(proc):

    try:
        return (proc.pid, proc.create_time())

    except (
        psutil.NoSuchProcess,
        psutil.AccessDenied,
        psutil.ZombieProcess
    ):
        return None


def scan_processes():

    active = set()

    for proc in psutil.process_iter():

        key = process_key(proc)

        if key is None:
            continue

        info = get_process_info(proc)

        if info is None:
            continue

        active.add(key)

        if key not in known_processes:

            known_processes[key] = True

            write_event(
                "PROCESS_STARTED",
                info
            )

        # Per-process CPU detection
        check_anomaly(
            (key, "PROCESS_CPU"),
            info["cpu_percent"],
            CPU_LIMIT,
            {
                "pid": info["pid"],
                "name": info["name"]
            }
        )

        # Per-process memory detection
        check_anomaly(
            (key, "PROCESS_MEMORY"),
            info["memory_percent"],
            MEMORY_LIMIT,
            {
                "pid": info["pid"],
                "name": info["name"]
            }
        )

    # Cleanup terminated processes
    for key in list(known_processes):

        if key not in active:

            del known_processes[key]

            for alert_key in list(streaks):

                if alert_key[0] == key:
                    del streaks[alert_key]
                    alert_history.pop(alert_key, None)


# ==========================================
# SYSTEM RESOURCE MONITORING
# ==========================================

def scan_system():

    global previous_net
    global previous_disk
    global previous_io_time
    global last_telemetry

    cpu = psutil.cpu_percent(interval=None)

    memory = psutil.virtual_memory()

    disk = psutil.disk_usage("/")

    check_anomaly(
        ("SYSTEM", "SYSTEM_CPU"),
        cpu,
        SYSTEM_CPU_LIMIT
    )

    check_anomaly(
        ("SYSTEM", "SYSTEM_MEMORY"),
        memory.percent,
        SYSTEM_MEMORY_LIMIT
    )

    check_anomaly(
        ("SYSTEM", "DISK_USAGE"),
        disk.percent,
        DISK_LIMIT
    )

    # Network throughput
    current_net = psutil.net_io_counters()

    # Disk I/O throughput
    current_disk = psutil.disk_io_counters()

    now = time.monotonic()
    elapsed = now - previous_io_time

    if elapsed > 0:

        network_rx = (
            current_net.bytes_recv - previous_net.bytes_recv
        ) / elapsed

        network_tx = (
            current_net.bytes_sent - previous_net.bytes_sent
        ) / elapsed

        disk_read = 0
        disk_write = 0

        if current_disk and previous_disk:

            disk_read = (
                current_disk.read_bytes - previous_disk.read_bytes
            ) / elapsed

            disk_write = (
                current_disk.write_bytes - previous_disk.write_bytes
            ) / elapsed

        previous_net = current_net
        previous_disk = current_disk
        previous_io_time = now

    else:
        network_rx = 0
        network_tx = 0
        disk_read = 0
        disk_write = 0

    # Periodic telemetry
    if now - last_telemetry >= TELEMETRY_INTERVAL:

        write_event(
            "SYSTEM_TELEMETRY",
            {
                "cpu_percent": cpu,
                "memory_percent": memory.percent,
                "memory_used_mb": round(memory.used / 1048576, 2),
                "disk_percent": disk.percent,
                "network_rx_bytes_per_sec": round(network_rx, 2),
                "network_tx_bytes_per_sec": round(network_tx, 2),
                "disk_read_bytes_per_sec": round(disk_read, 2),
                "disk_write_bytes_per_sec": round(disk_write, 2)
            }
        )

        last_telemetry = now


# ==========================================
# \MAIN
# ==========================================

def main():

    print("====================================")
    print("       LINUX SENTINEL PHASE 2")
    print("====================================")
    print("Status: ACTIVE")
    print("Monitoring interval:", INTERVAL)
    print("Consecutive samples:", CONSECUTIVE)
    print("CPU threshold:", CPU_LIMIT)
    print("Memory threshold:", MEMORY_LIMIT)
    print("System CPU threshold:", SYSTEM_CPU_LIMIT)
    print("System RAM threshold:", SYSTEM_MEMORY_LIMIT)
    print("Disk threshold:", DISK_LIMIT)
    print("====================================")

    # Initialize CPU counters
    psutil.cpu_percent(interval=None)

    # Register existing processes
    for proc in psutil.process_iter():

        key = process_key(proc)

        if key is not None:
            known_processes[key] = True

            try:
                proc.cpu_percent()
            except (
                psutil.NoSuchProcess,
                psutil.AccessDenied,
                psutil.ZombieProcess
            ):
                pass

    write_event(
        "AGENT_STARTED",
        {
            "phase": 2,
            "interval": INTERVAL,
            "consecutive_samples": CONSECUTIVE
        }
    )

    behavior_monitor = BehaviorMonitor(write_event)

    write_event(
        "BEHAVIOR_ENGINE_STARTED",
        {
            "phase": 3,
            "status": "active"
        }
    )

    # Initialize Phase 4 Malware Detection Engine
    malware_scanner = MalwareScanner(write_event)

    write_event(
        "MALWARE_ENGINE_STARTED",
        {
            "phase": 4,
            "status": "active"
        }
    )
    # Initialize Phase 5 Threat Scoring Engine
    global threat_scorer, response_engine
    threat_scorer = ThreatScorer()
    response_engine = ResponseEngine(
        write_event,
        mode="audit"
    )

    write_event(
        "THREAT_ENGINE_STARTED",
        {
            "phase": 5,
            "status": "active"
        }
    )

    write_event(
        "RESPONSE_ENGINE_STARTED",
        {
            "phase": 6,
            "status": "active",
            "mode": "audit"
        }
    )

    try:

        while True:

            time.sleep(INTERVAL)

            scan_processes()
            scan_system()
            behavior_monitor.scan()
            malware_scanner.scan()

    except KeyboardInterrupt:

        write_event(
            "AGENT_STOPPED",
            {"reason": "KeyboardInterrupt"}
        )

        print("LINUX SENTINEL stopped.")


if __name__ == "__main__":
    main()

