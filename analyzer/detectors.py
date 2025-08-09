from collections import defaultdict, Counter
from dataclasses import dataclass
from typing import Dict, Any, List, Iterable
from .utils import bucket_minute

@dataclass
class RuleConfig:
    ssh_fail_threshold_per_ip_per_minute: int = 5
    ssh_success_after_multiple_fails: int = 5
    sudo_fail_threshold_per_host_per_minute: int = 3
    web_burst_threshold_per_ip_per_minute: int = 120
    web_4xx_threshold_per_ip_per_minute: int = 20
    web_sqli_keywords: tuple = ("union select", "' or 1=1", "\" or 1=1", "sleep(", "benchmark(", "information_schema", "../", "%27%20or%201%3D1")
    web_scan_paths: tuple = ("/wp-login", "/wp-admin", "/.env", "/phpmyadmin", "/manager/html", "/login", "/admin", "/setup.php")

def detect_auth(records: Iterable[Dict[str, Any]], cfg: RuleConfig) -> List[Dict[str, Any]]:
    alerts = []
    per_ip_minute_fails = defaultdict(int)
    per_host_minute_sudo = defaultdict(int)
    last_fails_before_success = Counter()

    for rec in records:
        if rec.get("source") != "auth":
            continue
        ts = rec.get("timestamp")
        bucket = bucket_minute(ts)
        event = rec.get("event")
        ip = rec.get("ip")
        host = rec.get("host")
        user = rec.get("user")

        if event == "ssh_failed" and ip:
            key = (ip, bucket)
            per_ip_minute_fails[key] += 1
            last_fails_before_success[ip] += 1
            if per_ip_minute_fails[key] == cfg.ssh_fail_threshold_per_ip_per_minute:
                alerts.append({
                    "severity": "high",
                    "type": "ssh_bruteforce_suspected",
                    "ip": ip,
                    "user": user,
                    "count_last_minute": per_ip_minute_fails[key],
                    "at": bucket
                })

        if event == "ssh_success" and ip:
            fails = last_fails_before_success[ip]
            if fails >= cfg.ssh_success_after_multiple_fails:
                alerts.append({
                    "severity": "critical",
                    "type": "ssh_success_after_many_fails",
                    "ip": ip,
                    "user": user,
                    "recent_fail_count": fails,
                    "at": bucket
                })
            last_fails_before_success[ip] = 0

        if event == "sudo_auth_failure" and host:
            key = (host, bucket)
            per_host_minute_sudo[key] += 1
            if per_host_minute_sudo[key] == cfg.sudo_fail_threshold_per_host_per_minute:
                alerts.append({
                    "severity": "medium",
                    "type": "sudo_auth_failures_spike",
                    "host": host,
                    "count_last_minute": per_host_minute_sudo[key],
                    "at": bucket
                })
    return alerts

def detect_web(records: Iterable[Dict[str, Any]], cfg: RuleConfig) -> List[Dict[str, Any]]:
    alerts = []
    per_ip_minute = defaultdict(int)
    per_ip_minute_4xx = defaultdict(int)

    for rec in records:
        if rec.get("source") != "web":
            continue
        ts = rec.get("timestamp")
        bucket = bucket_minute(ts)
        ip = rec.get("ip")
        path = (rec.get("path") or "").lower()
        status = rec.get("status", 0)
        ua = (rec.get("ua") or "").lower()

        if ip:
            per_ip_minute[(ip, bucket)] += 1
            if per_ip_minute[(ip, bucket)] == cfg.web_burst_threshold_per_ip_per_minute:
                alerts.append({
                    "severity": "high",
                    "type": "http_burst",
                    "ip": ip,
                    "req_per_minute": per_ip_minute[(ip, bucket)],
                    "at": bucket
                })

        if status >= 400 and ip:
            per_ip_minute_4xx[(ip, bucket)] += 1
            if per_ip_minute_4xx[(ip, bucket)] == cfg.web_4xx_threshold_per_ip_per_minute:
                alerts.append({
                    "severity": "medium",
                    "type": "many_client_errors",
                    "ip": ip,
                    "4xx_last_minute": per_ip_minute_4xx[(ip, bucket)],
                    "at": bucket
                })

        # SQLi and traversal keywords
        suspicious_kw = [kw for kw in cfg.web_sqli_keywords if kw in path]
        if suspicious_kw:
            alerts.append({
                "severity": "high",
                "type": "sqli_or_traversal_pattern",
                "ip": ip,
                "path": rec.get("path"),
                "matched": suspicious_kw,
                "status": status,
                "at": bucket
            })

        # scanner/enum paths
        if any(path.startswith(p) for p in cfg.web_scan_paths):
            alerts.append({
                "severity": "low",
                "type": "scanner_like_path",
                "ip": ip,
                "path": rec.get("path"),
                "status": status,
                "at": bucket
            })

        # super-suspicious user agents (very naive)
        if ua in ("", "-", "curl", "wget", "python-requests/2.x"):
            alerts.append({
                "severity": "low",
                "type": "suspicious_user_agent",
                "ip": ip,
                "ua": rec.get("ua"),
                "path": rec.get("path"),
                "status": status,
                "at": bucket
            })
    return alerts

def run_all_detectors(records: List[Dict[str, Any]], cfg: RuleConfig) -> List[Dict[str, Any]]:
    auth_alerts = detect_auth(records, cfg)
    web_alerts = detect_web(records, cfg)
    return auth_alerts + web_alerts

