import time
import threading
import logging
import psutil
import pandas as pd
import numpy as np
from sklearn.ensemble import IsolationForest
from services.network_monitor import get_network_stats
from services.file_monitor import get_alerts as get_file_alerts

logger = logging.getLogger("CyberGuard.AIDetector")

ai_alerts = []
ai_status = {
    "trained": False,
    "samples": 0
}

samples_history = []
MAX_SAMPLES = 100
MIN_SAMPLES_TO_TRAIN = 30
model = None

_stop_event = threading.Event()
_thread = None
last_alert_time = 0

def detect_loop():
    global model, last_alert_time
    
    # Initialize CPU measurement (first call is always 0)
    psutil.cpu_percent(interval=None)
    
    while not _stop_event.is_set():
        try:
            # Gather metrics
            cpu_usage = psutil.cpu_percent(interval=None)
            ram_usage = psutil.virtual_memory().percent
            
            net_stats = get_network_stats()
            total_connections = net_stats.get("total_connections", 0)
            
            process_count = len(psutil.pids())
            file_alert_count = len(get_file_alerts())
            
            sample = [cpu_usage, ram_usage, total_connections, process_count, file_alert_count]
            samples_history.append(sample)
            
            # Enforce rolling window
            while len(samples_history) > MAX_SAMPLES:
                samples_history.pop(0)
                
            ai_status["samples"] = len(samples_history)
            
            if len(samples_history) >= MIN_SAMPLES_TO_TRAIN:
                # Train model
                try:
                    df = pd.DataFrame(samples_history, columns=['cpu', 'ram', 'conn', 'proc', 'file'])
                    new_model = IsolationForest(contamination=0.05, random_state=42)
                    new_model.fit(df)
                    model = new_model
                    ai_status["trained"] = True
                except Exception as e:
                    logger.error(f"Model training error: {e}")
                    
                # Predict for current sample
                if model is not None:
                    try:
                        X = np.array([sample])
                        prediction = model.predict(X)[0]
                        score = model.score_samples(X)[0]
                        
                        if prediction == -1:  # Anomaly detected
                            current_time = time.time()
                            if current_time - last_alert_time > 60:
                                last_alert_time = current_time
                                
                                logger.warning(f"Anomaly detected! Score: {score:.2f}")
                                
                                reason = "Unusual System Behavior"
                                if cpu_usage > 70 and total_connections > 30:
                                    reason = "Unusual CPU + Network spike"
                                elif ram_usage > 85:
                                    reason = "Critical Memory Anomaly"
                                elif file_alert_count > 2:
                                    reason = "High File Security Activity"
                                elif process_count > 250:
                                    reason = "Abnormal Process Spawning"
                                
                                alert = {
                                    "id": str(current_time),
                                    "type": "critical",
                                    "title": "Behavioral Threat Detected",
                                    "reason": reason,
                                    "score": round(float(score), 2),
                                    "time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(current_time))
                                }
                                
                                ai_alerts.insert(0, alert)
                                if len(ai_alerts) > 50:
                                    ai_alerts.pop()
                                    
                                # Trigger response engine
                                try:
                                    from services.response_engine import execute_response
                                    execute_response("process", "critical", {"pid": 0})
                                except Exception as e:
                                    logger.error(f"Response engine error: {e}")
                    except Exception as e:
                        logger.error(f"Prediction error: {e}")
                                
        except Exception as e:
            logger.error(f"Detect loop error: {e}")
            
        time.sleep(5)

def start_ai_detector():
    global _thread
    # Prevent duplicate threads on hot reload
    if _thread is not None and _thread.is_alive():
        logger.warning("AI detector already running, skipping duplicate start.")
        return _thread
    _stop_event.clear()
    _thread = threading.Thread(target=detect_loop, daemon=True)
    _thread.start()
    logger.info("AI detector thread started.")
    return _thread

def stop_ai_detector():
    _stop_event.set()

def get_ai_alerts():
    return ai_alerts

def get_ai_status():
    return ai_status
