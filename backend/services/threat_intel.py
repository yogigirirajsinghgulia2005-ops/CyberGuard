import os
import logging
import requests
import time

logger = logging.getLogger("CyberGuard.ThreatIntel")

cache = {}
CACHE_DURATION = 86400
threat_alerts = []

def check_ip_reputation(ip):
    if ip in cache:
        if time.time() - cache[ip]['timestamp'] < CACHE_DURATION:
            return cache[ip]['data']
    
    if len(cache) > 500:
        cutoff = time.time() - CACHE_DURATION
        stale = [k for k, v in cache.items() if v['timestamp'] < cutoff]
        for k in stale:
            del cache[k]
            
    vt_key = os.getenv("VIRUSTOTAL_API_KEY")
    abuse_key = os.getenv("ABUSEIPDB_API_KEY")
    
    result = {
        "ip": ip, "abuse_score": 0, "country": "Unknown",
        "reports": 0, "malicious": False, "source": "safe",
        "time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
    }
    
    if not vt_key or not abuse_key or vt_key == "YOUR_KEY" or abuse_key == "YOUR_KEY":
        result['source'] = 'skipped'
        cache[ip] = {"data": result, "timestamp": time.time()}
        return result

    try:
        abuse_res = requests.get('https://api.abuseipdb.com/api/v2/check',
            headers={'Accept': 'application/json', 'Key': abuse_key},
            params={'ipAddress': ip, 'maxAgeInDays': '90'}, timeout=5)
        if abuse_res.status_code == 200:
            d = abuse_res.json().get('data', {})
            result['abuse_score'] = d.get('abuseConfidenceScore', 0)
            result['country'] = d.get('countryCode', 'Unknown')
            result['reports'] = d.get('totalReports', 0)

        vt_res = requests.get(f'https://www.virustotal.com/api/v3/ip_addresses/{ip}',
            headers={'x-apikey': vt_key}, timeout=5)
        if vt_res.status_code == 200:
            stats = vt_res.json().get('data', {}).get('attributes', {}).get('last_analysis_stats', {})
            if stats.get('malicious', 0) > 0:
                result['malicious'] = True

        if result['abuse_score'] > 50 or result['malicious']:
            result['source'] = 'danger'
        elif result['abuse_score'] > 0:
            result['source'] = 'suspicious'
            
        cache[ip] = {"data": result, "timestamp": time.time()}
        return result
    except requests.exceptions.Timeout:
        result['source'] = 'timeout'
        return result
    except Exception as e:
        logger.error(f"Error checking IP {ip}: {e}")
        result['source'] = 'error'
        return result

def add_threat_alert(ip):
    reputation = check_ip_reputation(ip)
    if not any(a.get('ip') == ip for a in threat_alerts):
        threat_alerts.insert(0, reputation)
        if len(threat_alerts) > 50:
            threat_alerts.pop()
    return reputation

def get_threat_alerts():
    return threat_alerts
