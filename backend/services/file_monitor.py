import os
import time
import logging
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
from pathlib import Path

logger = logging.getLogger("CyberGuard.FileMonitor")

SUSPICIOUS_EXTENSIONS = {'.exe', '.bat', '.cmd', '.scr', '.ps1', '.vbs', '.js', '.jar'}
CRITICAL_EXTENSIONS = {'.exe', '.bat', '.cmd', '.ps1'}

alerts = []
last_event_time = {}

class SecurityEventHandler(FileSystemEventHandler):
    def on_created(self, event):
        self._handle(event)

    def on_modified(self, event):
        self._handle(event)
        
    def _handle(self, event):
        if event.is_directory:
            return
        try:
            file_path = event.src_path
            current_time = time.time()
            
            # Deduplicate events within 3 seconds
            if file_path in last_event_time and current_time - last_event_time[file_path] < 3:
                return
            last_event_time[file_path] = current_time
            
            # Prune stale dedup entries
            if len(last_event_time) > 500:
                cutoff = current_time - 10
                for k in [k for k, v in last_event_time.items() if v < cutoff]:
                    del last_event_time[k]

            ext = Path(file_path).suffix.lower()
            filename = Path(file_path).name

            # ── AI Scanner: analyze EVERY new file ──
            try:
                from services.file_ai_scanner import scan_file
                scan_result = scan_file(file_path)
                
                if scan_result:
                    ai_score = scan_result.get("score", 0)
                    ai_verdict = scan_result.get("verdict", "safe")
                    
                    # Auto/Smart response based on AI score
                    if ai_score >= 50:
                        try:
                            from services.response_engine import execute_response
                            severity = "critical" if ai_score >= 70 else "warning"
                            execute_response("file", severity, {
                                "path": file_path,
                                "score": ai_score,
                                "verdict": ai_verdict
                            })
                        except Exception as e:
                            logger.error(f"Response engine error: {e}")
            except Exception as e:
                logger.error(f"AI scanner error: {e}")

            # ── Legacy alert for known suspicious extensions ──
            if ext in SUSPICIOUS_EXTENSIONS:
                logger.info(f"Suspicious file detected: {filename}")
                alert_type = "critical" if ext in CRITICAL_EXTENSIONS else "warning"
                
                alert = {
                    "id": str(current_time) + "_" + filename,
                    "type": alert_type,
                    "title": "Suspicious File Detected",
                    "file": filename,
                    "path": file_path,
                    "time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(current_time))
                }
                
                alerts.insert(0, alert)
                if len(alerts) > 50:
                    alerts.pop()

        except Exception as e:
            logger.error(f"Event processing error: {e}")

def start_monitor():
    observer = Observer()
    handler = SecurityEventHandler()
    home = str(Path.home())
    
    folders = [
        os.path.join(home, "Downloads"),
        os.path.join(home, "Desktop"),
        os.path.join(home, "Documents")
    ]
    
    monitored = False
    for folder in folders:
        if os.path.exists(folder):
            try:
                observer.schedule(handler, folder, recursive=True)
                monitored = True
                logger.info(f"Monitoring: {folder}")
            except Exception as e:
                logger.warning(f"Cannot monitor {folder}: {e}")
                
    if not monitored:
        dl = os.path.join(home, "Downloads")
        os.makedirs(dl, exist_ok=True)
        try:
            observer.schedule(handler, dl, recursive=True)
            logger.info(f"Fallback monitoring: {dl}")
        except Exception as e:
            logger.error(f"Fallback failed: {e}")
    
    try:
        observer.start()
        logger.info("File observer started.")
    except Exception as e:
        logger.error(f"Failed to start observer: {e}")
        
    return observer

def get_alerts():
    return alerts
