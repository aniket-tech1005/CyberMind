import uuid
from typing import Any, Dict, List, Tuple
import pandas as pd
from sklearn.ensemble import IsolationForest


def _severity_from_score(score: float) -> str:
    if score >= 85:
        return "critical"
    if score >= 65:
        return "high"
    if score >= 40:
        return "medium"
    if score >= 20:
        return "low"
    return "info"


def _confidence_from_hits(rule_hits: List[str], anomaly_score: float) -> str:
    if len(rule_hits) >= 2 or (len(rule_hits) >= 1 and anomaly_score >= 60):
        return "high"
    if len(rule_hits) == 1 or anomaly_score >= 65:
        return "medium"
    return "low"


def analyze_logs(
    df: pd.DataFrame,
    batch_id: str,
    is_demo: bool = False,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """
    Run deterministic rule-based detection + Scikit-learn Isolation Forest anomaly scoring
    on normalized log DataFrame.
    Returns (log_records, detection_findings).
    """
    work = df.copy().sort_values("parsed_ts").reset_index(drop=True)
    work["log_id"] = [f"log_{uuid.uuid4().hex[:12]}" for _ in range(len(work))]
    work["hour_of_day"] = work["parsed_ts"].dt.hour
    work["is_failed"] = work["status"].isin({"failed", "failure", "denied", "error"}).astype(int)

    # Precompute rolling/window features per source_ip and username
    ip_fail_counts: Dict[int, int] = {}
    ip_distinct_ports: Dict[int, int] = {}
    impossible_travel_flags: Dict[int, str] = {}

    for idx, row in work.iterrows():
        t_cur = row["parsed_ts"]
        t_5m = t_cur - pd.Timedelta(minutes=5)
        t_60m = t_cur - pd.Timedelta(minutes=60)

        same_ip_5m = work[
            (work["source_ip"] == row["source_ip"])
            & (work["parsed_ts"] >= t_5m)
            & (work["parsed_ts"] <= t_cur)
        ]
        ip_fail_counts[idx] = int(same_ip_5m["is_failed"].sum())
        ports_5m = same_ip_5m[same_ip_5m["dest_port"] > 0]["dest_port"].nunique()
        ip_distinct_ports[idx] = int(ports_5m)

        # Impossible travel: same user in >=2 distinct non-UNKNOWN geos within 60 minutes
        same_user_60m = work[
            (work["username"] == row["username"])
            & (work["parsed_ts"] >= t_60m)
            & (work["parsed_ts"] <= t_cur)
            & (work["geo_location"] != "UNKNOWN")
        ]
        geos = sorted(same_user_60m["geo_location"].unique().tolist())
        if len(geos) >= 2:
            impossible_travel_flags[idx] = " -> ".join(geos)

    work["ip_fail_count_5m"] = work.index.map(ip_fail_counts)
    work["ip_distinct_ports"] = work.index.map(ip_distinct_ports)

    # Isolation Forest anomaly scoring
    feature_cols = [
        "hour_of_day",
        "is_failed",
        "ip_fail_count_5m",
        "ip_distinct_ports",
        "bytes_sent",
        "dest_port",
    ]
    if len(work) >= 5:
        model = IsolationForest(
            n_estimators=100,
            contamination=0.15,
            random_state=42,
        )
        X = work[feature_cols].astype(float)
        model.fit(X)
        raw_scores = model.decision_function(X)  # lower = more anomalous
        min_s, max_s = float(raw_scores.min()), float(raw_scores.max())
        span = (max_s - min_s) if (max_s - min_s) > 1e-9 else 1.0
        # Invert and scale to 0..100 (100 = most anomalous)
        work["anomaly_score"] = [
            round(((max_s - float(s)) / span) * 100.0, 2) for s in raw_scores
        ]
    else:
        work["anomaly_score"] = [
            65.0 if (r["is_failed"] == 1 or r["ip_fail_count_5m"] >= 5) else 15.0
            for _, r in work.iterrows()
        ]

    data_label = "DEMO DATA" if is_demo else "USER DATA"
    log_records: List[Dict[str, Any]] = []
    detections: List[Dict[str, Any]] = []

    for idx, row in work.iterrows():
        log_doc = {
            "log_id": row["log_id"],
            "batch_id": batch_id,
            "timestamp": row["timestamp"],
            "event_type": row["event_type"],
            "source_ip": row["source_ip"],
            "dest_ip": row["dest_ip"],
            "dest_port": int(row["dest_port"]),
            "username": row["username"],
            "status": row["status"],
            "geo_location": row["geo_location"],
            "bytes_sent": int(row["bytes_sent"]),
            "notes": row["notes"],
            "is_demo": is_demo,
            "data_label": data_label,
        }
        log_records.append(log_doc)

        rule_hits: List[str] = []
        evidence_parts: List[str] = []
        why_parts: List[str] = []
        fp_parts: List[str] = []
        next_steps: List[str] = []
        rule_boost = 0.0

        # Rule 1: Brute Force (>= 5 failed attempts from same IP in 5m)
        if row["ip_fail_count_5m"] >= 5:
            rule_hits.append("brute_force")
            rule_boost += 55.0
            evidence_parts.append(
                f"{row['ip_fail_count_5m']} failed auth events from {row['source_ip']} within 5 minutes"
            )
            why_parts.append(
                "High-frequency authentication failures from a single source IP indicate automated credential guessing."
            )
            fp_parts.append(
                "Misconfigured service account, expired password cache, or automated health-check script."
            )
            next_steps.append(
                f"Review authentication history for '{row['username']}' and verify whether {row['source_ip']} is an authorized host."
            )

        # Rule 2: Impossible Travel
        if idx in impossible_travel_flags:
            rule_hits.append("impossible_travel")
            rule_boost += 45.0
            evidence_parts.append(
                f"User '{row['username']}' observed across multiple regions ({impossible_travel_flags[idx]}) within 60 minutes"
            )
            why_parts.append(
                "Geographically distant logins in a short window suggest credential sharing or token/account compromise."
            )
            fp_parts.append("Corporate VPN exit node switching or mobile carrier IP routing.")
            next_steps.append(
                f"Confirm recent travel or VPN usage directly with '{row['username']}' via an out-of-band channel."
            )

        # Rule 3: Odd Hours (00:00 - 05:00 UTC)
        if 0 <= int(row["hour_of_day"]) <= 5:
            rule_hits.append("odd_hours_activity")
            rule_boost += 20.0
            evidence_parts.append(
                f"Event occurred at {row['timestamp']} (off-hours UTC 00:00-05:00)"
            )
            why_parts.append("Activity outside normal business hours increases risk of unauthorized access.")
            fp_parts.append("Scheduled overnight maintenance, global team shift, or automated batch job.")

        # Rule 4: Port-Scan-Like Pattern (>= 5 distinct dest ports in 5m)
        if row["ip_distinct_ports"] >= 5:
            rule_hits.append("port_scan_pattern")
            rule_boost += 50.0
            evidence_parts.append(
                f"Source IP {row['source_ip']} probed {row['ip_distinct_ports']} distinct destination ports within 5 minutes"
            )
            why_parts.append(
                "Rapidly probing multiple ports is characteristic of network reconnaissance."
            )
            fp_parts.append("Authorized vulnerability scanner or internal network discovery tool.")
            next_steps.append(
                f"Verify if {row['source_ip']} belongs to an approved vulnerability scanning schedule."
            )

        anomaly_score = float(row["anomaly_score"])
        risk_score = round(min(100.0, max(anomaly_score * 0.6 + rule_boost, anomaly_score)), 2)
        severity = _severity_from_score(risk_score)

        # Store detections for anything notable (rule hit or anomaly_score >= 55)
        if rule_hits or anomaly_score >= 55.0:
            if not evidence_parts:
                evidence_parts.append(
                    f"Isolation Forest anomaly score {anomaly_score}/100 for {row['event_type']} from {row['source_ip']}"
                )
            if not why_parts:
                why_parts.append(
                    "Event feature profile deviates significantly from the baseline log distribution."
                )
            if not fp_parts:
                fp_parts.append("Rare but legitimate administrative activity or unusual payload size.")
            if not next_steps:
                next_steps.append("Correlate this event with surrounding host and identity logs.")

            detections.append(
                {
                    "detection_id": f"det_{uuid.uuid4().hex[:12]}",
                    "batch_id": batch_id,
                    "log_id": row["log_id"],
                    "timestamp": row["timestamp"],
                    "event_type": row["event_type"],
                    "source_ip": row["source_ip"],
                    "username": row["username"],
                    "severity": severity,
                    "risk_score": risk_score,
                    "anomaly_score": anomaly_score,
                    "rule_hits": rule_hits,
                    "evidence": "; ".join(evidence_parts),
                    "explanation": (
                        f"Detected {', '.join(rule_hits) if rule_hits else 'statistical anomaly'} "
                        f"(risk {risk_score}/100, ML anomaly {anomaly_score}/100)."
                    ),
                    "what_happened": (
                        f"{row['event_type']} ({row['status']}) by '{row['username']}' "
                        f"from {row['source_ip']} to {row['dest_ip'] or 'target'}:{row['dest_port']}."
                    ),
                    "why_suspicious": " ".join(why_parts),
                    "confidence": _confidence_from_hits(rule_hits, anomaly_score),
                    "possible_false_positives": " ".join(fp_parts),
                    "recommended_next_steps": next_steps,
                    "is_demo": is_demo,
                    "data_label": data_label,
                }
            )

    return log_records, detections
