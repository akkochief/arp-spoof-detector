import os
import shutil
import asyncio
from typing import Optional
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, UploadFile, File, HTTPException
from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse, FileResponse, JSONResponse
from fastapi.middleware.cors import CORSMiddleware

from engine.detector import ARPDetector
from engine.arp_sniffer import ARPSniffer
from engine.pcap_analyzer import PCAPAnalyzer
from simulator.arp_simulator import ARPSimulator
from api.websocket_manager import WebSocketManager
from utils.export_report import export_alerts_to_json, export_alerts_to_csv

app = FastAPI(title="SentinelARP Professional API", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

detector = ARPDetector()
sniffer = ARPSniffer(detector)
simulator = ARPSimulator(detector)
ws_manager = WebSocketManager()

loop = asyncio.get_event_loop() if asyncio.get_event_loop().is_running() else None

def alert_event_listener(alert_data: dict):
    try:
        asyncio.run_coroutine_threadsafe(
            ws_manager.broadcast({"type": "NEW_ALERT", "alert": alert_data}),
            asyncio.get_event_loop()
        )
    except Exception:
        pass

detector.register_alert_callback(alert_event_listener)

simulator.populate_baseline()

STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "static")
if os.path.exists(STATIC_DIR):
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

@app.get("/")
async def get_index():
    index_file = os.path.join(STATIC_DIR, "index.html")
    if os.path.exists(index_file):
        return FileResponse(index_file)
    return HTMLResponse("<h2>SentinelARP API Server Running</h2>")

@app.get("/api/status")
async def get_status():
    gw = detector.gateway_guard
    return {
        "status": "UNDER ATTACK" if detector.stats["threats_detected"] > 0 else "PROTECTED",
        "gateway_ip": gw.gateway_ip,
        "gateway_mac": gw.gateway_mac,
        "gateway_locked": gw.is_locked,
        "stats": detector.stats,
        "active_devices_count": len(detector.mac_table.get_all_entries()),
        "sniffer_running": sniffer.running,
        "simulator_running": simulator.running
    }

@app.get("/api/devices")
async def get_devices():
    return detector.mac_table.get_all_entries()

@app.get("/api/alerts")
async def get_alerts():
    return detector.alerts

@app.post("/api/simulate/{attack_type}")
async def trigger_simulation(attack_type: str):
    if attack_type == "gateway":
        simulator.trigger_gateway_poisoning()
    elif attack_type == "flood":
        simulator.trigger_gratuitous_flood()
    elif attack_type == "flipflop":
        simulator.trigger_mitm_flip_flop()
    elif attack_type == "sweep":
        simulator.trigger_arp_sweep()
    elif attack_type == "start_auto":
        simulator.start_background_simulation()
    elif attack_type == "stop_auto":
        simulator.stop()
    else:
        raise HTTPException(status_code=400, detail="Unknown attack type")

    return {"message": f"Simulation '{attack_type}' executed successfully"}

@app.post("/api/upload-pcap")
async def upload_pcap(file: UploadFile = File(...)):
    temp_dir = "/tmp/sentinel_pcap"
    os.makedirs(temp_dir, exist_ok=True)
    temp_path = os.path.join(temp_dir, file.filename)

    with open(temp_path, "wb") as buffer:
        shutil.copyfileobj(file.file, buffer)

    try:
        report = PCAPAnalyzer.analyze_file(temp_path)
        return JSONResponse(content=report)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
    finally:
        if os.path.exists(temp_path):
            os.remove(temp_path)

@app.get("/api/export/json")
async def export_json():
    filepath = "/tmp/sentinel_alerts_report.json"
    export_alerts_to_json(detector.alerts, filepath)
    return FileResponse(filepath, filename="sentinel_alerts_report.json", media_type="application/json")

@app.get("/api/export/csv")
async def export_csv():
    filepath = "/tmp/sentinel_alerts_report.csv"
    export_alerts_to_csv(detector.alerts, filepath)
    return FileResponse(filepath, filename="sentinel_alerts_report.csv", media_type="text/csv")

@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    await ws_manager.connect(websocket)
    try:

        await websocket.send_json({
            "type": "INITIAL_STATE",
            "stats": detector.stats,
            "alerts": detector.alerts,
            "devices": detector.mac_table.get_all_entries()
        })
        while True:
            data = await websocket.receive_text()

            if data == "ping":
                await websocket.send_text("pong")
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)
