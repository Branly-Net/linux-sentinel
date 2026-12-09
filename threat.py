#!/usr/bin/env python3

import time
from collections import deque


class ThreatScorer:

    def __init__(self):

        # Penyimpanan event dalam 10 menit terakhir
        self.window_seconds = 600
        self.events = deque()

        # Bobot setiap jenis event
        self.weights = {
            "RESOURCE_ANOMALY": 10,
            "SYSTEM_RESOURCE_ANOMALY": 10,
            "SUSPICIOUS_EXECUTABLE_PATH": 20,
            "SUSPICIOUS_COMMAND": 20,
            "PROCESS_SPAWN_ANOMALY": 15,
            "DELETED_EXECUTABLE": 25,
            "PERSISTENCE_CREATED": 25,
            "PERSISTENCE_MODIFIED": 25,
            "PERSISTENCE_DELETED": 15,
            "YARA_DETECTION": 40,
            "CLAMAV_DETECTION": 60
        }

    def calculate_level(self, score):

        if score == 0:
            return "NORMAL"

        elif score < 30:
            return "LOW"

        elif score < 60:
            return "MEDIUM"

        elif score < 80:
            return "HIGH"

        return "CRITICAL"

    def process_event(self, event_type, data):

        weight = self.weights.get(event_type, 0)

        # Abaikan event yang tidak memiliki bobot
        if weight == 0:
            return None

        now = time.monotonic()

        # Masukkan event baru
        self.events.append({
            "time": now,
            "event_type": event_type,
            "weight": weight,
            "data": data
        })

        # Hapus event yang sudah melewati jendela 10 menit
        while self.events and now - self.events[0]["time"] > self.window_seconds:
            self.events.popleft()

        # Hitung total skor
        total_score = sum(
            event["weight"] for event in self.events
        )

        # Batasi skor maksimal 100
        total_score = min(total_score, 100)

        level = self.calculate_level(total_score)

        return {
            "score": total_score,
            "level": level,
            "window_seconds": self.window_seconds,
            "event_type": event_type,
            "event_weight": weight,
            "total_events": len(self.events),
            "description": "Threat score updated"
        }
