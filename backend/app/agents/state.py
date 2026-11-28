import operator
from typing import Annotated, Any, Dict, List, TypedDict


def _merge_dicts(left: Dict[str, Any], right: Dict[str, Any]) -> Dict[str, Any]:
    merged = dict(left or {})
    for k, v in (right or {}).items():
        merged[k] = v
    return merged


class InvestigationState(TypedDict):
    investigation_id: str
    request: str
    batch_id: str
    requested_by: str
    requested_by_role: str
    is_demo: bool
    data_label: str

    plan: List[str]
    logs: List[Dict[str, Any]]
    detections: List[Dict[str, Any]]

    detection_summary: Dict[str, Any]
    log_timeline: Dict[str, Any]
    threat_intel: Dict[str, Any]
    finding: Dict[str, Any]
    verification: Dict[str, Any]

    retry_count: int
    evidence_sufficient: bool
    ethics_decision: Dict[str, Any]
    report_id: str
    approval_id: str

    agent_records: Annotated[Dict[str, Dict[str, Any]], _merge_dicts]
    execution_trace: Annotated[List[Dict[str, Any]], operator.add]
    current_node: str
    status: str
