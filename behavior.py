
#!/usr/bin/env python3

import os
import time
import glob
import stat
import psutil
from collections import defaultdict, deque


class BehaviorMonitor:

    def __init__(self, event_writer):

        self.write_event = event_writer

        self.seen_processes = set()
        self.parent_children = defaultdict(deque)
        self.alert_history = {}

        self.initialized = False
        self.persistence_baseline = {}

        self.cooldown = 60
        self.child_limit = 10
        self.child_window = 30

        self.suspicious_paths = (
            "/tmp/",
            "/var/tmp/",
            "/dev/shm/",
            "/run/user/"
        )

        self.suspicious_patterns = [
            ("CURL_PIPE_SHELL", "curl", "|bash"),
            ("WGET_PIPE_SHELL", "wget", "|sh"),
            ("BASE64_DECODE", "base64", "-d"),
            ("PRIVILEGE_MODE_CHANGE", "chmod", "+s"),
            ("NETWORK_SHELL", "/dev/tcp/", None),
        ]

        self.persistence_targets = [
            "/etc/crontab",
            "/etc/cron.d",
            "/etc/systemd/system",
            "/etc/rc.local",
            "/root/.config/autostart"
        ]

        self.persistence_targets.extend(
            glob.glob("/home/*/.config/autostart")
        )

    # ==================================
    # ALERT COOLDOWN
    # ==================================

    def allowed(self, key):

        now = time.monotonic()
        previous = self.alert_history.get(key, 0)

        if now - previous >= self.cooldown:

            self.alert_history[key] = now
            return True

        return False

    # ==================================
    # PROCESS MONITOR
    # ==================================

    def scan_processes(self):

        active = set()
        new_processes = []

        for proc in psutil.process_iter():

            try:

                key = (
                    proc.pid,
                    proc.create_time()
                )

                active.add(key)

                if not self.initialized:

                    self.seen_processes.add(key)
                    continue

                if key not in self.seen_processes:

                    self.seen_processes.add(key)
                    new_processes.append(proc)

            except (
                psutil.NoSuchProcess,
                psutil.AccessDenied,
                psutil.ZombieProcess
            ):
                continue

        # Initialize baseline
        if not self.initialized:

            self.initialized = True
            return

        # Analyze new processes
        for proc in new_processes:

            self.analyze_process(proc)

        # Cleanup exited processes
        self.seen_processes.intersection_update(active)

    # ==================================
    # PROCESS ANALYSIS
    # ==================================

    def analyze_process(self, proc):

        try:

            with proc.oneshot():

                pid = proc.pid
                ppid = proc.ppid()
                name = proc.name()
                exe = proc.exe()
                cmdline = proc.cmdline()

            process_info = {
                "pid": pid,
                "ppid": ppid,
                "name": name,
                "exe": exe
            }

            # Suspicious executable location
            for path in self.suspicious_paths:

                if exe.startswith(path):

                    key = (pid, "SUSPICIOUS_PATH")

                    if self.allowed(key):

                        self.write_event(
                            "SUSPICIOUS_EXECUTABLE_PATH",
                            process_info
                        )

                    break

            # Deleted executable
            if exe.endswith(" (deleted)"):

                self.write_event(
                    "DELETED_EXECUTABLE",
                    process_info
                )

            # Command-line analysis
            self.analyze_command(
                pid,
                name,
                cmdline
            )

            # Parent-child monitoring
            self.analyze_parent_child(
                pid,
                ppid,
                name
            )

        except (
            psutil.NoSuchProcess,
            psutil.AccessDenied,
            psutil.ZombieProcess
        ):
            pass

    # ==================================
    # COMMAND LINE ANALYSIS
    # ==================================

    def analyze_command(self, pid, name, cmdline):

        command = " ".join(cmdline).lower()

        for rule, first, second in self.suspicious_patterns:

            if first in command and (second is None or second in command):

                key = (pid, rule)

                if self.allowed(key):

                    self.write_event(
                        "SUSPICIOUS_COMMAND",
                        {
                            "pid": pid,
                            "process": name,
                            "rule": rule,
                            "matched_indicators": [
                                first,
                                second
                            ]
                        }
                    )

    # ==================================
    # PARENT CHILD MONITOR
    # ==================================

    def analyze_parent_child(self, pid, ppid, name):

        now = time.monotonic()

        children = self.parent_children[ppid]

        children.append(now)

        # Keep only events inside time window
        while children and now - children[0] > self.child_window:

            children.popleft()

        if len(children) >= self.child_limit:

            key = (ppid, "PROCESS_SPAWN")

            if self.allowed(key):

                self.write_event(
                    "PROCESS_SPAWN_ANOMALY",
                    {
                        "parent_pid": ppid,
                        "new_child_pid": pid,
                        "child_name": name,
                        "children_in_window": len(children),
                        "window_seconds": self.child_window
                    }
                )

    # ==================================
    # PERSISTENCE MONITOR
    # ==================================

    def get_persistence_snapshot(self):

        snapshot = {}

        for target in self.persistence_targets:

            paths = [target]

            if os.path.isdir(target):

                try:

                    with os.scandir(target) as entries:

                        paths.extend(
                            entry.path for entry in entries
                        )

                except OSError:
                    continue

            for path in paths:

                try:

                    info = os.lstat(path)

                    snapshot[path] = (
                        info.st_mode,
                        info.st_uid,
                        info.st_gid,
                        info.st_size,
                        info.st_mtime_ns,
                        info.st_ino,
                        os.readlink(path)
                        if stat.S_ISLNK(info.st_mode)
                        else None
                    )

                except (OSError, PermissionError):
                    continue

        return snapshot

    def scan_persistence(self):

        current = self.get_persistence_snapshot()

        if not self.persistence_baseline:

            self.persistence_baseline = current
            return

        previous = self.persistence_baseline

        # New files
        for path in current.keys() - previous.keys():

            self.write_event(
                "PERSISTENCE_CREATED",
                {
                    "path": path,
                    "location": "startup_configuration"
                }
            )

        # Modified files
        for path in current.keys() & previous.keys():

            if current[path] != previous[path]:

                self.write_event(
                    "PERSISTENCE_MODIFIED",
                    {
                        "path": path,
                        "location": "startup_configuration"
                    }
                )

        # Deleted files
        for path in previous.keys() - current.keys():

            self.write_event(
                "PERSISTENCE_DELETED",
                {
                    "path": path,
                    "location": "startup_configuration"
                }
            )

        self.persistence_baseline = current

    # ==================================
    # MAIN SCAN
    # ==================================

    def scan(self):

        self.scan_processes()
        self.scan_persistence()
