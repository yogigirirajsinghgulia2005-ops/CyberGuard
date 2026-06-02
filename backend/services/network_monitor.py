import time
import threading
import logging
import psutil
import ipaddress

logger = logging.getLogger("CyberGuard.NetworkMonitor")

network_alerts = []
network_stats = {
    "total_connections": 0,
    "established": 0,
    "listening": 0
}

RISKY_PORTS = {4444, 1337, 6667, 23}
last_alert_time = {}

_stop_event = threading.Event()
_thread = None

def monitor_loop():
    while not _stop_event.is_set():
        try:
            conns = psutil.net_connections(kind='inet')
            total = len(conns)
            established = 0
            listening = 0
            
            ip_counts = {}
            for c in conns:
                if c.raddr:
                    ip_counts[c.raddr.ip] = ip_counts.get(c.raddr.ip, 0) + 1
            
            for c in conns:
                if c.status == 'ESTABLISHED':
                    established += 1
                elif c.status == 'LISTEN':
                    listening += 1
                
                if not c.raddr:
                    continue
                    
                remote_ip = c.raddr.ip
                remote_port = c.raddr.port
                
                try:
                    ip_obj = ipaddress.ip_address(remote_ip)
                    if ip_obj.is_private or ip_obj.is_loopback:
                        continue
                except ValueError:
                    continue
                
                alert_type = "warning"
                title = "Suspicious Network Connection"
                
                if remote_port in RISKY_PORTS:
                    alert_type = "critical"
                    title = "Risky Port Detected"
                elif ip_counts.get(remote_ip, 0) >= 3:
                    alert_type = "warning"
                    title = "Multiple Rapid Connections"
                else:
                    continue
                    
                current_time = time.time()
                if remote_ip in last_alert_time and current_time - last_alert_time[remote_ip] < 60:
                    continue
                
                # Prune stale dedup entries to prevent memory leak
                if len(last_alert_time) > 500:
                    cutoff = current_time - 120
                    stale = [k for k, v in last_alert_time.items() if v < cutoff]
                    for k in stale:
                        del last_alert_time[k]
                    
                last_alert_time[remote_ip] = current_time
                logger.info(f"Suspicious connection: {remote_ip}:{remote_port}")
                
                # Auto check reputation
                try:
                    from services.threat_intel import add_threat_alert
                    add_threat_alert(remote_ip)
                except Exception as e:
                    logger.warning(f"Threat intel query failed for {remote_ip}: {e}")
                
                alert = {
                    "id": str(current_time) + "_" + remote_ip,
                    "type": alert_type,
                    "title": title,
                    "ip": remote_ip,
                    "port": remote_port,
                    "status": c.status,
                    "time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(current_time))
                }
                
                network_alerts.insert(0, alert)
                if len(network_alerts) > 50:
                    network_alerts.pop()
                    
                # Trigger response engine
                try:
                    from services.response_engine import execute_response
                    execute_response("network", alert_type, {"ip": remote_ip})
                except Exception as e:
                    logger.error(f"Response engine error: {e}")
                        
            network_stats["total_connections"] = total
            network_stats["established"] = established
            network_stats["listening"] = listening

        except psutil.AccessDenied:
            pass
        except Exception as e:
            logger.error(f"Monitor loop error: {e}")
            
        time.sleep(5)

def start_network_monitor():
    global _thread
    # Prevent duplicate threads on hot reload
    if _thread is not None and _thread.is_alive():
        logger.warning("Network monitor already running, skipping duplicate start.")
        return _thread
    _stop_event.clear()
    _thread = threading.Thread(target=monitor_loop, daemon=True)
    _thread.start()
    logger.info("Network monitor thread started.")
    return _thread

def stop_network_monitor():
    _stop_event.set()

def get_network_alerts():
    return network_alerts

def get_network_stats():
    return network_stats
