#!/usr/bin/env python3
import argparse
from pathlib import Path
from typing import List, Dict, Any
from tqdm import tqdm
import pandas as pd

from analyzer.parsers import parse_auth_file, parse_access_file
from analyzer.detectors import run_all_detectors, RuleConfig
from analyzer.utils import to_dataframe, write_output

def guess_type(path: str) -> str:
    name = Path(path).name.lower()
    if "auth" in name or "syslog" in name:
        return "auth"
    if "access" in name or "nginx" in name:
        return "web"
    # fallback: try both
    return "both"

def parse_file(path: str) -> List[Dict[str, Any]]:
    t = guess_type(path)
    records: List[Dict[str, Any]] = []
    if t in ("auth", "both"):
        for rec in parse_auth_file(path):
            records.append(rec)
    if t in ("web", "both"):
        for rec in parse_access_file(path):
            records.append(rec)
    return records

def main():
    ap = argparse.ArgumentParser(description="Log Analyzer for Suspicious Activity")
    ap.add_argument("-i", "--input", required=True, nargs="+", help="Log file(s) to analyze (.log or .gz)")
    ap.add_argument("-o", "--output", default="outputs/alerts.csv", help="Where to write alerts (CSV/JSON)")
    ap.add_argument("--csv-all-records", default=None, help="Optional: dump parsed records to CSV")
    ap.add_argument("--ssh-fail-threshold", type=int, default=5)
    ap.add_argument("--ssh-success-after-fails", type=int, default=5)
    ap.add_argument("--sudo-fail-threshold", type=int, default=3)
    ap.add_argument("--web-burst-threshold", type=int, default=120)
    ap.add_argument("--web-4xx-threshold", type=int, default=20)
    args = ap.parse_args()

    cfg = RuleConfig(
        ssh_fail_threshold_per_ip_per_minute=args.ssh_fail_threshold,
        ssh_success_after_multiple_fails=args.ssh_success_after_fails,
        sudo_fail_threshold_per_host_per_minute=args.sudo_fail_threshold,
        web_burst_threshold_per_ip_per_minute=args.web_burst_threshold,
        web_4xx_threshold_per_ip_per_minute=args.web_4xx_threshold
    )

    all_records: List[Dict[str, Any]] = []
    for p in tqdm(args.input, desc="Parsing"):
        all_records.extend(parse_file(p))

    df_records = to_dataframe(all_records)
    if args.csv_all_records:
        Path(args.csv_all_records).parent.mkdir(parents=True, exist_ok=True)
        df_records.to_csv(args.csv_all_records, index=False)

    alerts = run_all_detectors(df_records.to_dict(orient="records"), cfg)
    df_alerts = pd.DataFrame(alerts)
    if df_alerts.empty:
        print("No alerts detected.")
    else:
        print(f"Detected {len(df_alerts)} alerts.")
    write_output(df_alerts, args.output)
    print(f"Alerts written to {args.output}")

if __name__ == "__main__":
    main()

