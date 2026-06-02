import os
import json
import logging
import threading

logger = logging.getLogger("CyberGuard.LogManager")

LOG_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'logs')
LOG_FILE = os.path.join(LOG_DIR, 'security_logs.json')
MAX_LOGS = 1000

_lock = threading.Lock()

def init_logs():
    os.makedirs(LOG_DIR, exist_ok=True)
    if not os.path.exists(LOG_FILE):
        with open(LOG_FILE, 'w') as f:
            json.dump([], f)

def get_logs():
    init_logs()
    try:
        with _lock:
            with open(LOG_FILE, 'r') as f:
                data = json.load(f)
                return data if isinstance(data, list) else []
    except (json.JSONDecodeError, IOError):
        logger.warning("Log file corrupted or unreadable, returning empty.")
        return []

def add_log(log_entry):
    with _lock:
        logs = get_logs.__wrapped__() if hasattr(get_logs, '__wrapped__') else _read_logs_unsafe()
        
        # Duplicate spam prevention
        if logs:
            last = logs[0]
            if (last.get("title") == log_entry.get("title") and 
                last.get("details") == log_entry.get("details") and
                last.get("action") == log_entry.get("action")):
                return
                
        logs.insert(0, log_entry)
        
        if len(logs) > MAX_LOGS:
            logs = logs[:MAX_LOGS]
            
        try:
            with open(LOG_FILE, 'w') as f:
                json.dump(logs, f, indent=2)
        except Exception as e:
            logger.error(f"Failed to write log: {e}")

def _read_logs_unsafe():
    """Read logs without acquiring lock (caller must hold lock)."""
    init_logs()
    try:
        with open(LOG_FILE, 'r') as f:
            data = json.load(f)
            return data if isinstance(data, list) else []
    except (json.JSONDecodeError, IOError):
        return []

def get_log_stats():
    logs = get_logs()
    return {
        "total_alerts": len(logs),
        "critical_threats": sum(1 for log in logs if log.get("type") == "critical"),
        "actions_taken": sum(1 for log in logs if log.get("action") and log.get("action") not in ["none", "pending_user"]),
        "files_quarantined": sum(1 for log in logs if log.get("action") == "quarantined"),
        "ips_blocked": sum(1 for log in logs if log.get("action") == "blocked_ip"),
        "ai_anomalies": sum(1 for log in logs if log.get("source") == "ai_detector"),
    }
