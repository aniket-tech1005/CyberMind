import io
import json
from pathlib import Path
from typing import Tuple
import pandas as pd
from fastapi import HTTPException, UploadFile, status
from app.config import get_settings

ALLOWED_EXTENSIONS = {".csv", ".json"}
REQUIRED_COLUMNS = {"timestamp", "event_type", "source_ip", "username", "status"}
MAX_ROWS = 10000


async def validate_and_parse_log_file(file: UploadFile) -> Tuple[pd.DataFrame, str]:
    """
    Validate uploaded log file (extension, size, schema) and parse into a normalized DataFrame.
    Treats all log contents strictly as untrusted data.
    """
    settings = get_settings()
    filename = (file.filename or "upload").strip()
    ext = Path(filename).suffix.lower()

    if ext not in ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unsupported file type. Only .csv and .json files are permitted.",
        )

    raw_bytes = await file.read()
    max_bytes = settings.MAX_UPLOAD_MB * 1024 * 1024
    if not raw_bytes:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file is empty.",
        )
    if len(raw_bytes) > max_bytes:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"File exceeds maximum allowed size of {settings.MAX_UPLOAD_MB} MB.",
        )

    try:
        if ext == ".csv":
            df = pd.read_csv(io.BytesIO(raw_bytes), dtype=str, keep_default_na=False)
        else:
            parsed = json.loads(raw_bytes.decode("utf-8"))
            if isinstance(parsed, dict) and "logs" in parsed:
                parsed = parsed["logs"]
            if not isinstance(parsed, list):
                raise ValueError("JSON must be an array of log objects or {'logs': [...]}.")
            df = pd.DataFrame(parsed)
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Malformed CSV or JSON log file.",
        )

    if df.empty:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Log file contains zero records.",
        )
    if len(df) > MAX_ROWS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Log file exceeds maximum row limit of {MAX_ROWS}.",
        )

    df.columns = [str(c).strip().lower() for c in df.columns]
    missing = REQUIRED_COLUMNS - set(df.columns)
    if missing:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Missing required log columns: {', '.join(sorted(missing))}.",
        )

    # Normalize optional columns
    optional_defaults = {
        "dest_ip": "",
        "dest_port": 0,
        "geo_location": "UNKNOWN",
        "bytes_sent": 0,
        "notes": "",
    }
    for col, default_val in optional_defaults.items():
        if col not in df.columns:
            df[col] = default_val

    # Parse timestamps and numeric fields safely
    df["parsed_ts"] = pd.to_datetime(df["timestamp"], utc=True, errors="coerce")
    if df["parsed_ts"].isna().any():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="One or more rows contain invalid timestamps.",
        )

    df["timestamp"] = df["parsed_ts"].dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    df["event_type"] = df["event_type"].astype(str).str.strip().str.lower()
    df["source_ip"] = df["source_ip"].astype(str).str.strip()
    df["dest_ip"] = df["dest_ip"].astype(str).str.strip()
    df["username"] = df["username"].astype(str).str.strip()
    df["status"] = df["status"].astype(str).str.strip().str.lower()
    df["geo_location"] = df["geo_location"].astype(str).str.strip().replace("", "UNKNOWN")
    df["notes"] = df["notes"].astype(str).str.strip()
    df["dest_port"] = pd.to_numeric(df["dest_port"], errors="coerce").fillna(0).astype(int)
    df["bytes_sent"] = pd.to_numeric(df["bytes_sent"], errors="coerce").fillna(0).astype(int)

    return df, filename
