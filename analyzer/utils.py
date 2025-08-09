import gzip
import json
from pathlib import Path
from datetime import datetime, timezone
from dateutil import parser as dtparser
import pandas as pd
from typing import Iterable, Dict, Any, Optional

def read_text_lines(path: str) -> Iterable[str]:
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"Input file not found: {path}")
    if p.suffix == ".gz":
        with gzip.open(p, "rt", errors="ignore") as f:
            for line in f:
                yield line.rstrip("\n")
    else:
        with open(p, "rt", errors="ignore") as f:
            for line in f:
                yield line.rstrip("\n")

def parse_ts_any(value: str, default_year: Optional[int] = None) -> Optional[datetime]:
    """
    Parse many log timestamps. Returns timezone-aware UTC datetime when possible.
    If month/day without year (e.g., 'Aug  9 12:30:01'), inject current year or default_year.
    """
    try:
        dt = dtparser.parse(value, fuzzy=True, default=datetime(default_year or datetime.now().year, 1, 1))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            dt = dt.astimezone(timezone.utc)
        return dt
    except Exception:
        return None

def to_dataframe(records: Iterable[Dict[str, Any]]) -> pd.DataFrame:
    df = pd.DataFrame(list(records))
    if not df.empty and "timestamp" in df.columns:
        df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce", utc=True)
    return df

def write_output(df: pd.DataFrame, out_path: str) -> None:
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    if out.suffix.lower() == ".json":
        records = df.to_dict(orient="records")
        with open(out, "w") as f:
            json.dump(records, f, indent=2, default=str)
    else:
        # default to CSV
        df.to_csv(out, index=False)

def bucket_minute(ts: datetime) -> str:
    if ts is None:
        return "unknown"
    ts = ts.astimezone(timezone.utc).replace(second=0, microsecond=0)
    return ts.isoformat()

def safe_int(x, fallback=0):
    try:
        return int(x)
    except Exception:
        return fallback

