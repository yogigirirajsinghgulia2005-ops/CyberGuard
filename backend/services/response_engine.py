import os
import logging
import psutil
import time
from config.settings_manager import get_settings
from services.log_manager import add_log

logger = logging.getLogger("CyberGuard.ResponseEngine")

def execute_response(alert_type, severity, target_info):
    try:
        settings = get_settings()
    except Exception:
        settings = {"protection_mode": "manual"}
    mode = settings.get("protection_mode", "manual")
    
    logger.info(f"Alert: {alert_type} ({severity}) - Mode: {mode}")
    
    res = {"action_taken": "none", "reason": "unknown"}
    
    if mode == "manual":
        res = {"action_taken": "none", "reason": "manual mode"}
    elif mode == "auto":
        res = _take_action(alert_type, target_info)
    elif mode == "smart":
        if severity == "critical":
            res = _take_action(alert_type, target_info)
        else:
            res = {"action_taken": "pending_user", "reason": "smart mode waiting for user"}

    log_entry = {
        "type": severity,
        "source": "ai_detector" if alert_type == "process" else alert_type + "_monitor",
        "title": f"Security Alert: {alert_type.capitalize()}",
        "details": str(target_info),
        "time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime()),
        "action": res.get("action_taken", "none")
    }
    
    if res.get("action_taken") == "failed":
        log_entry["details"] += f" (Error: {res.get('error', 'unknown')})"
        
    try:
        add_log(log_entry)
    except Exception as e:
        logger.error(f"Failed to write log: {e}")
    
    return res

def _take_action(alert_type, target_info):
    action_taken = "none"
    try:
        if alert_type == "file":
            path = target_info.get("path", "")
            # Sanitize: block path traversal
            if ".." in path or not os.path.isabs(path):
                return {"action_taken": "failed", "error": "Invalid path"}
            if os.path.exists(path):
                quarantine_path = path + ".quarantine"
                os.rename(path, quarantine_path)
                logger.info(f"Quarantined file: {path}")
                action_taken = "quarantined"
        
        elif alert_type == "network":
            ip = target_info.get("ip", "")
            logger.info(f"Blocked IP: {ip} (Simulated)")
            action_taken = "blocked_ip"
            
        elif alert_type == "process":
            pid = target_info.get("pid", 0)
            if pid and pid > 0:
                p = psutil.Process(pid)
                p.kill()
                logger.info(f"Killed process: {pid}")
                action_taken = "killed_process"
                
    except Exception as e:
        logger.error(f"Action failed: {e}")
        return {"action_taken": "failed", "error": str(e)}
        
    return {"action_taken": action_taken}
