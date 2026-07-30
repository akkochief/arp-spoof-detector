import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from engine.detector import ARPDetector
from simulator.arp_simulator import ARPSimulator
from utils.export_report import export_alerts_to_json, export_alerts_to_csv

def test_engine():
    print("[TEST] Initializing ARPDetector...")
    detector = ARPDetector(gateway_ip="192.168.1.1", gateway_mac="00:11:22:33:44:55")
    simulator = ARPSimulator(detector)

    print("[TEST] Populating baseline topology...")
    simulator.populate_baseline()
    assert len(detector.mac_table.get_all_entries()) > 0, "MAC Table should contain baseline entries"

    print("[TEST] Testing Gateway Poisoning Detection...")
    simulator.trigger_gateway_poisoning()
    alerts = [a for a in detector.alerts if a["vector"] == "GATEWAY_POISONING"]
    assert len(alerts) > 0, "Gateway poisoning alert should be triggered"
    print(f"  -> Successfully triggered Gateway Poisoning Alert: {alerts[0]['title']}")

    print("[TEST] Testing Gratuitous ARP Flood...")
    simulator.trigger_gratuitous_flood()
    alerts_unsol = [a for a in detector.alerts if a["vector"] == "UNSOLICITED_REPLY"]
    assert len(alerts_unsol) > 0, "Gratuitous ARP alert should be triggered"
    print(f"  -> Successfully triggered Gratuitous ARP Alert: {alerts_unsol[0]['title']}")

    print("[TEST] Testing MAC Flip-Flop (MITM)...")
    simulator.trigger_mitm_flip_flop()
    alerts_flip = [a for a in detector.alerts if a["vector"] == "MAC_FLIP_FLOP"]
    assert len(alerts_flip) > 0, "MAC Flip-Flop alert should be triggered"
    print(f"  -> Successfully triggered MAC Flip-Flop Alert: {alerts_flip[0]['title']}")

    print("[TEST] Testing Export Utilities...")
    json_path = export_alerts_to_json(detector.alerts, "/tmp/test_alerts.json")
    csv_path = export_alerts_to_csv(detector.alerts, "/tmp/test_alerts.csv")
    assert os.path.exists(json_path) and os.path.exists(csv_path), "Export files must exist"
    print("  -> Export utilities verified.")

    print("\n✅ ALL ENGINE VERIFICATION TESTS PASSED SUCCESSFULLY!")

if __name__ == "__main__":
    test_engine()
