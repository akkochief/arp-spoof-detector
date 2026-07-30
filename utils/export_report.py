import json
import csv
from datetime import datetime
from typing import List, Dict, Any

def export_alerts_to_json(alerts: List[Dict[str, Any]], filepath: str) -> str:
    data = {
        "generated_at": datetime.now().isoformat(),
        "total_alerts": len(alerts),
        "alerts": alerts
    }
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    return filepath

def export_alerts_to_csv(alerts: List[Dict[str, Any]], filepath: str) -> str:
    fieldnames = [
        "id", "timestamp", "severity", "vector", "title",
        "attacker_ip", "attacker_mac", "victim_ip", "victim_mac", "description"
    ]
    with open(filepath, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for alert in alerts:
            writer.writerow(alert)
    return filepath
