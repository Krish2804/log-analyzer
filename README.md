# Log Analyzer for Suspicious Activity

A lightweight, rule-based analyzer for Linux **auth/syslog** and **Apache/Nginx access logs**. Detects SSH brute force, sudo authentication spikes, HTTP bursts, suspicious paths (SQLi/traversal), and scanner-like behavior. Includes a CLI and a Streamlit dashboard.

## Features
- Parse **auth/syslog** (sshd, sudo) and **web access** logs (combined/common).
- Detect:
  - SSH brute-force (fails per IP per minute)
  - SSH success **after many fails** (likely compromised credentials)
  - Sudo authentication failure spikes
  - HTTP bursts per IP per minute
  - Many 4xx per IP per minute
  - SQLi / traversal keywords and scanner-like paths
  - Suspicious user-agents (very basic)
- Output alerts to CSV/JSON; optional dump of parsed records.
- Streamlit dashboard for quick uploads and analysis.

## Quickstart

```bash
# 1) Create venv (optional) and install deps
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt

# 2) Run CLI on sample logs
python cli.py -i samples/auth.log samples/access.log -o outputs/alerts.csv --csv-all-records outputs/records.csv

# 3) Open the dashboard
streamlit run dashboard.py
```

CLI usage

python cli.py -i /var/log/auth.log /var/log/apache2/access.log -o outputs/alerts.csv \
  --ssh-fail-threshold 5 \
  --ssh-success-after-fails 5 \
  --sudo-fail-threshold 3 \
  --web-burst-threshold 120 \
  --web-4xx-threshold 20

