import re
from typing import Any, Dict, Optional, Set, Tuple

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"
)
IPV6_RE = re.compile(r"\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b")
USERNAME_KEYS = {"username", "user", "actor_id", "target_user", "account", "uploaded_by"}

# Per-agent data minimization allowlists
AGENT_FIELD_ALLOWLISTS: Dict[str, Set[str]] = {
    "orchestrator": {
        "request",
        "batch_id",
        "total_events",
        "detections_count",
        "severity_summary",
    },
    "threat_detection": {
        "batch_id",
        "detections",
        "rule_hits",
        "risk_score",
        "anomaly_score",
        "severity",
        "event_type",
    },
    "log_analysis": {
        "batch_id",
        "logs",
        "timestamp",
        "event_type",
        "status",
        "dest_port",
        "geo_location",
        "notes",
    },
    "threat_intelligence": {
        "indicators",
        "source_ip",
        "geo_location",
        "event_type",
    },
    "investigation": {
        "request",
        "detections",
        "timeline_summary",
        "threat_intel",
        "similar_incidents",
    },
    "verification": {
        "finding",
        "evidence",
        "confidence",
        "retry_count",
    },
    "ethics_policy": {
        "finding",
        "recommended_next_steps",
        "policy_checks",
        "pii_masked",
    },
}


class _MaskRegistry:
    def __init__(self) -> None:
        self.email_map: Dict[str, str] = {}
        self.ip_map: Dict[str, str] = {}
        self.user_map: Dict[str, str] = {}
        self.reverse_map: Dict[str, str] = {}

    def token_for_email(self, val: str) -> str:
        if val not in self.email_map:
            tok = f"[EMAIL_{len(self.email_map) + 1}]"
            self.email_map[val] = tok
            self.reverse_map[tok] = val
        return self.email_map[val]

    def token_for_ip(self, val: str) -> str:
        if val not in self.ip_map:
            tok = f"[IP_{len(self.ip_map) + 1}]"
            self.ip_map[val] = tok
            self.reverse_map[tok] = val
        return self.ip_map[val]

    def token_for_user(self, val: str) -> str:
        if not val or val.startswith("[USER_"):
            return val
        if val not in self.user_map:
            tok = f"[USER_{len(self.user_map) + 1}]"
            self.user_map[val] = tok
            self.reverse_map[tok] = val
        return self.user_map[val]


def _mask_string(
    text: str,
    reg: _MaskRegistry,
    known_usernames: Set[str],
) -> str:
    masked = EMAIL_RE.sub(lambda m: reg.token_for_email(m.group(0)), text)
    masked = IPV4_RE.sub(lambda m: reg.token_for_ip(m.group(0)), masked)
    masked = IPV6_RE.sub(lambda m: reg.token_for_ip(m.group(0)), masked)

    for uname in sorted(known_usernames, key=len, reverse=True):
        if len(uname) >= 2:
            pattern = re.compile(rf"(?<!\w){re.escape(uname)}(?!\w)")
            masked = pattern.sub(reg.token_for_user(uname), masked)

    return masked


def _mask_recursive(
    obj: Any,
    reg: _MaskRegistry,
    known_usernames: Set[str],
    parent_key: Optional[str] = None,
) -> Any:
    if isinstance(obj, dict):
        # Collect any usernames in this dict first so inline mentions are also masked
        for k, v in obj.items():
            if k.lower() in USERNAME_KEYS and isinstance(v, str) and v.strip():
                known_usernames.add(v.strip())
        return {
            k: _mask_recursive(v, reg, known_usernames, parent_key=k.lower())
            for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [_mask_recursive(item, reg, known_usernames, parent_key=parent_key) for item in obj]
    if isinstance(obj, str):
        if parent_key in USERNAME_KEYS and obj.strip():
            known_usernames.add(obj.strip())
            return reg.token_for_user(obj.strip())
        return _mask_string(obj, reg, known_usernames)
    return obj


def mask_pii(
    data: Any,
    known_usernames: Optional[Set[str]] = None,
) -> Tuple[Any, Dict[str, str]]:
    """
    Deterministically mask emails, usernames, and IP addresses before any data reaches an LLM.
    Returns (masked_data, reverse_token_map).
    """
    reg = _MaskRegistry()
    usernames = set(known_usernames or set())
    masked = _mask_recursive(data, reg, usernames)
    return masked, dict(reg.reverse_map)


def minimize_for_agent(agent_name: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    """
    Filter a payload dictionary to only the fields allowlisted for the specified agent.
    """
    allowlist = AGENT_FIELD_ALLOWLISTS.get(agent_name.strip().lower(), set())
    if not allowlist:
        return {}
    return {k: v for k, v in payload.items() if k in allowlist}
