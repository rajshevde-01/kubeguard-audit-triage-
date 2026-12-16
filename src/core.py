import json
import yaml
from src.rules import AuditEvent, DetectionRule
from rich.console import Console

class AuditEngine:
    def __init__(self, config_path: str):
        with open(config_path, 'r') as f:
            self.config = yaml.safe_load(f)
        self.weights = self.config.get("risk_weights", {})

    def process_file(self, file_path: str):
        findings = []
        with open(file_path, 'r') as f:
            for line in f:
                try:
                    data = json.loads(line)
                    event = AuditEvent(**data)
                    score, reasons = DetectionRule.evaluate(event, self.weights)
                    
                    if score > 0:
                        findings.append({
                            "user": event.user.get("username"),
                            "ip": event.sourceIPs[0] if event.sourceIPs else "unknown",
                            "score": score,
                            "reasons": ", ".join(reasons),
                            "timestamp": data.get("requestReceivedTimestamp")
                        })
                except Exception:
                    continue
        return findings