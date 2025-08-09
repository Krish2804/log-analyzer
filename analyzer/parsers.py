import re
from typing import Iterable, Dict, Any, Optional
from .utils import read_text_lines, parse_ts_any

# --- AUTH / SYSLOG PARSER (sshd, sudo, etc.) ---

AUTH_TS = r"(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
AUTH_HOSTPROC = r"(?P<host>\S+)\s+(?P<proc>\w+(?:\[\d+\])?):"
AUTH_PREFIX = re.compile(fr"^{AUTH_TS}\s+{AUTH_HOSTPROC}\s+")

SSH_FAILED = re.compile(r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+) port \d+")
SSH_ACCEPT = re.compile(r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)")
SUDO_FAIL  = re.compile(r"sudo: .*authentication failure")

def parse_auth_line(line: str) -> Optional[Dict[str, Any]]:
    m = AUTH_PREFIX.match(line)
    if not m:
        return None
    ts = parse_ts_any(m.group("ts"))
    proc = m.group("proc")
    msg_start = m.end()
    message = line[msg_start:].strip()
    record = {
        "source": "auth",
        "timestamp": ts,
        "host": m.group("host"),
        "proc": proc,
        "message": message
    }

    # classify
    if "sshd" in proc:
        if SSH_FAILED.search(message):
            mm = SSH_FAILED.search(message)
            record.update({
                "event": "ssh_failed",
                "user": mm.group("user"),
                "ip": mm.group("ip")
            })
        elif SSH_ACCEPT.search(message):
            mm = SSH_ACCEPT.search(message)
            record.update({
                "event": "ssh_success",
                "user": mm.group("user"),
                "ip": mm.group("ip")
            })
        else:
            record["event"] = "ssh_other"
    elif "sudo" in proc:
        if SUDO_FAIL.search(message):
            record["event"] = "sudo_auth_failure"
        else:
            record["event"] = "sudo_other"
    else:
        record["event"] = "other"
    return record

def parse_auth_file(path: str) -> Iterable[Dict[str, Any]]:
    for line in read_text_lines(path):
        rec = parse_auth_line(line)
        if rec:
            yield rec

# --- WEB ACCESS LOG PARSER (Apache/Nginx combined or common) ---

# Example combined: 1.2.3.4 - - [09/Aug/2025:12:31:05 +0000] "GET /index.php?id=1 HTTP/1.1" 200 123 "-" "Mozilla/5.0"
COMBINED = re.compile(
    r'(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] '
    r'"(?P<method>GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH) (?P<path>\S+)(?: HTTP/\d\.\d)?" '
    r'(?P<status>\d{3}) (?P<size>\S+) "(?P<ref>[^"]*)" "(?P<ua>[^"]*)"'
)

COMMON = re.compile(
    r'(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] '
    r'"(?P<method>GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH) (?P<path>\S+)(?: HTTP/\d\.\d)?" '
    r'(?P<status>\d{3}) (?P<size>\S+)'
)

def parse_access_line(line: str) -> Optional[Dict[str, Any]]:
    m = COMBINED.match(line) or COMMON.match(line)
    if not m:
        return None
    ts = parse_ts_any(m.group("ts"))
    return {
        "source": "web",
        "timestamp": ts,
        "ip": m.group("ip"),
        "method": m.group("method"),
        "path": m.group("path"),
        "status": int(m.group("status")),
        "size": m.group("size"),
        "ua": m.groupdict().get("ua")
    }

def parse_access_file(path: str) -> Iterable[Dict[str, Any]]:
    for line in read_text_lines(path):
        rec = parse_access_line(line)
        if rec:
            yield rec

