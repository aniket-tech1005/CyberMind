from datetime import datetime
from enum import Enum
from typing import Any, Dict, Optional
from pydantic import BaseModel, Field


class Role(str, Enum):
    ADMIN = "admin"
    ANALYST = "analyst"
    VIEWER = "viewer"


class UserPublic(BaseModel):
    id: str
    username: str
    email: str
    role: Role
    is_active: bool = True
    is_demo: bool = False


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=2, max_length=64)
    password: str = Field(..., min_length=6, max_length=128)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserPublic


class PolicyCheckRequest(BaseModel):
    agent: Optional[str] = None
    action: str = Field(..., min_length=2, max_length=64)
    resource: str = Field(..., min_length=1, max_length=128)


class PolicyCheckResult(BaseModel):
    allow: bool
    reason: str
    action: str
    resource: str
    agent: Optional[str] = None
    user_role: Optional[str] = None


class AuditLogEntry(BaseModel):
    seq: int
    timestamp: datetime
    actor_id: str
    actor_role: str
    agent: Optional[str] = None
    action: str
    resource: str
    decision: str
    reason: str
    metadata: Dict[str, Any] = Field(default_factory=dict)
    prev_hash: str
    entry_hash: str


class ChainVerificationResult(BaseModel):
    valid: bool
    total_entries: int
    broken_at_seq: Optional[int] = None
    reason: str


class SecurityLogRecord(BaseModel):
    log_id: str
    batch_id: str
    timestamp: str
    event_type: str
    source_ip: str
    dest_ip: str = ""
    dest_port: int = 0
    username: str
    status: str
    geo_location: str = "UNKNOWN"
    bytes_sent: int = 0
    notes: str = ""
    is_demo: bool = False
    data_label: str = "USER DATA"


class DetectionResult(BaseModel):
    detection_id: str
    batch_id: str
    log_id: str
    timestamp: str
    event_type: str
    source_ip: str
    username: str
    severity: str
    risk_score: float
    anomaly_score: float
    rule_hits: list[str] = Field(default_factory=list)
    evidence: str
    explanation: str
    what_happened: str
    why_suspicious: str
    confidence: str
    possible_false_positives: str
    recommended_next_steps: list[str] = Field(default_factory=list)
    is_demo: bool = False
    data_label: str = "USER DATA"


class LogUploadResponse(BaseModel):
    batch_id: str
    filename: str
    total_events: int
    detections_count: int
    high_or_critical_count: int
    data_label: str
    summary: str
