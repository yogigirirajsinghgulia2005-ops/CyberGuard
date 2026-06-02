import logging
from dotenv import load_dotenv
load_dotenv()

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, field_validator
from contextlib import asynccontextmanager
import psutil
import platform
import time
import os
from services.file_monitor import start_monitor as start_file_monitor, get_alerts as get_file_alerts
from services.network_monitor import start_network_monitor, stop_network_monitor, get_network_alerts, get_network_stats
from services.threat_intel import check_ip_reputation, get_threat_alerts
from services.ai_detector import start_ai_detector, stop_ai_detector, get_ai_alerts, get_ai_status
from config.settings_manager import get_settings, set_mode, ALLOWED_MODES
from services.log_manager import get_logs, get_log_stats
from services.report_generator import generate_pdf_report
from services.file_ai_scanner import get_scan_results

# Structured logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)
logger = logging.getLogger("CyberGuard")

# Keep observer references
file_observer = None

@asynccontextmanager
async def lifespan(app: FastAPI):
    global file_observer
    logger.info("Starting CyberGuard monitoring services...")
    file_observer = start_file_monitor()
    start_network_monitor()
    start_ai_detector()
    logger.info("All services started successfully.")
    yield
    logger.info("Shutting down CyberGuard services...")
    if file_observer:
        file_observer.stop()
        file_observer.join()
    stop_network_monitor()
    stop_ai_detector()
    logger.info("All services stopped.")

app = FastAPI(title="CyberGuard Backend", lifespan=lifespan)

# Allow frontend localhost ports
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://localhost:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

class ModeRequest(BaseModel):
    mode: str
    
    @field_validator("mode")
    @classmethod
    def validate_mode(cls, v):
        if v not in ALLOWED_MODES:
            raise ValueError(f"Invalid mode. Allowed: {ALLOWED_MODES}")
        return v

@app.get("/health")
def health_check():
    return {"status": "ok", "message": "CyberGuard backend running"}

@app.get("/api/settings")
def api_get_settings():
    try:
        return get_settings()
    except Exception:
        return {"protection_mode": "manual"}

@app.post("/api/settings/mode")
def api_set_mode(req: ModeRequest):
    try:
        set_mode(req.mode)
        logger.info(f"Protection mode changed to: {req.mode}")
        return {"status": "success", "mode": req.mode}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception:
        raise HTTPException(status_code=500, detail="Failed to save settings")

@app.get("/api/system-stats")
def system_stats():
    try:
        battery_info = psutil.sensors_battery()
        battery = battery_info.percent if battery_info else None
        
        return {
            "cpu_usage": psutil.cpu_percent(interval=1),
            "ram_usage": psutil.virtual_memory().percent,
            "disk_usage": psutil.disk_usage('/').percent,
            "process_count": len(psutil.pids()),
            "uptime": int(time.time() - psutil.boot_time()),
            "system": platform.system(),
            "hostname": platform.node(),
            "battery": battery
        }
    except Exception as e:
        logger.error(f"System stats error: {e}")
        raise HTTPException(status_code=500, detail="Failed to fetch system stats")

@app.get("/api/file-alerts")
def file_alerts():
    try:
        return get_file_alerts()
    except Exception:
        return []

@app.get("/api/file-monitor-status")
def file_monitor_status():
    try:
        status = "active" if file_observer and file_observer.is_alive() else "inactive"
    except Exception:
        status = "unknown"
    return {"status": status}

@app.get("/api/network-alerts")
def network_alerts():
    try:
        return get_network_alerts()
    except Exception:
        return []

@app.get("/api/network-stats")
def network_stats():
    try:
        return get_network_stats()
    except Exception:
        return {"total_connections": 0, "established": 0, "listening": 0}

@app.get("/api/check-ip/{ip}")
def check_ip(ip: str):
    try:
        return check_ip_reputation(ip)
    except Exception as e:
        logger.error(f"IP check error for {ip}: {e}")
        return {"ip": ip, "abuse_score": 0, "country": "Unknown", "reports": 0, "malicious": False, "source": "error"}

@app.get("/api/threat-alerts")
def threat_alerts_endpoint():
    try:
        return get_threat_alerts()
    except Exception:
        return []

@app.get("/api/ai-alerts")
def ai_alerts_endpoint():
    try:
        return get_ai_alerts()
    except Exception:
        return []

@app.get("/api/ai-status")
def ai_status_endpoint():
    try:
        return get_ai_status()
    except Exception:
        return {"trained": False, "samples": 0}

@app.get("/api/logs")
def api_get_logs():
    try:
        return get_logs()
    except Exception:
        return []

@app.get("/api/log-stats")
def api_get_log_stats():
    try:
        return get_log_stats()
    except Exception:
        return {"total_alerts": 0, "critical_threats": 0, "actions_taken": 0, "files_quarantined": 0, "ips_blocked": 0, "ai_anomalies": 0}

@app.post("/api/generate-report")
def api_generate_report():
    try:
        generate_pdf_report()
        logger.info("PDF report generated successfully.")
        return {"status": "success"}
    except Exception as e:
        logger.error(f"Report generation error: {e}")
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/api/download-report")
def api_download_report():
    report_path = os.path.join(os.path.dirname(__file__), 'logs', 'CyberGuard_Report.pdf')
    if not os.path.exists(report_path):
        raise HTTPException(status_code=404, detail="Report not found. Generate one first.")
    return FileResponse(report_path, filename="CyberGuard_Report.pdf", media_type="application/pdf")

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="127.0.0.1", port=8000, reload=True)
