
#!/usr/bin/env python3

class ResponseEngine:
    """
    Phase 6: Audit-only response policy.
    Tidak menjalankan tindakan otomatis pada sistem.
    """

    def __init__(self, event_writer, mode="audit"):
        self.event_writer = event_writer
        self.mode = mode
        self.last_level = None

    def process_score(self, score_result):

        level = score_result.get("level", "NORMAL")
        score = score_result.get("score", 0)

        # Catat perubahan level agar tidak menghasilkan alert berulang.
        if level == self.last_level:
            return

        self.last_level = level

        if level not in ("HIGH", "CRITICAL"):
            return

        if level == "CRITICAL":
            recommendation = (
                "Immediate operator review recommended"
            )
        else:
            recommendation = (
                "Investigate related security events"
            )

        self.event_writer(
            "RESPONSE_RECOMMENDATION",
            {
                "mode": self.mode,
                "score": score,
                "level": level,
                "recommended_action": "MANUAL_REVIEW",
                "automatic_action": False,
                "recommendation": recommendation,
                "description": (
                    "Response policy triggered; "
                    "no automatic system changes performed"
                )
            }
        )
