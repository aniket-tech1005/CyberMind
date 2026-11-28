import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List
from app.agents.state import InvestigationState
from app.config import get_settings
from app.core.audit import log_audit_event
from app.core.pii_masker import mask_pii, minimize_for_agent
from app.core.policy import FORBIDDEN_ACTIONS, check_policy
from app.db.chroma import index_incident_summary, search_similar_incidents
from app.db.mongo import get_db
from app.db.seed import AGENT_DESCRIPTIONS
from app.services.llm_client import StructuredFindingOutput, StructuredLLMClient
from app.services.threat_intel import lookup_threat_intel

_llm_client = StructuredLLMClient()


async def _guard_and_audit(
    state: InvestigationState,
    agent_name: str,
    action: str,
    resource: str,
) -> None:
    db = get_db()
    agent_doc = await db["agents"].find_one({"name": agent_name})
    if agent_doc and not agent_doc.get("enabled", True):
        await log_audit_event(
            db=db,
            actor_id=state["requested_by"],
            actor_role=state["requested_by_role"],
            agent=agent_name,
            action=action,
            resource=resource,
            decision="deny",
            reason=f"Agent '{agent_name}' is disabled by administrator.",
        )
        raise RuntimeError(f"Agent '{agent_name}' is disabled by administrator.")

    user_ctx = {
        "username": state["requested_by"],
        "role": state["requested_by_role"],
        "is_active": True,
    }
    policy = check_policy(
        user=user_ctx,
        agent=agent_name,
        action=action,
        resource=resource,
    )
    await log_audit_event(
        db=db,
        actor_id=state["requested_by"],
        actor_role=state["requested_by_role"],
        agent=agent_name,
        action=action,
        resource=resource,
        decision="allow" if policy.allow else "deny",
        reason=policy.reason,
    )
    if not policy.allow:
        raise RuntimeError(policy.reason)


async def _record_agent_execution(
    state: InvestigationState,
    agent_name: str,
    assigned_task: str,
    sanitized_input: Dict[str, Any],
    output: Dict[str, Any],
    duration_ms: int,
    status: str = "completed",
) -> Dict[str, Any]:
    now_iso = datetime.now(timezone.utc).isoformat()
    prev_record = state.get("agent_records", {}).get(agent_name, {})
    history = list(prev_record.get("execution_history", []))
    history_entry = {
        "timestamp": now_iso,
        "investigation_id": state["investigation_id"],
        "task": assigned_task,
        "status": status,
        "duration_ms": duration_ms,
    }
    history.append(history_entry)

    record = {
        "name": agent_name,
        "description": AGENT_DESCRIPTIONS.get(agent_name, ""),
        "status": status,
        "assigned_task": assigned_task,
        "input": sanitized_input,
        "output": output,
        "execution_history": history,
    }

    db = get_db()
    await db["agents"].update_one(
        {"name": agent_name},
        {
            "$set": {"status": "idle", "last_run_at": now_iso},
            "$inc": {"workload": 1, "errors": 1 if status == "error" else 0},
            "$push": {"history": {"$each": [history_entry], "$slice": -20}},
        },
    )
    return record


async def orchestrator_node(state: InvestigationState) -> Dict[str, Any]:
    t0 = time.monotonic()
    agent_name = "orchestrator"
    task = "Build investigation plan and coordinate parallel detection and log analysis."
    await _guard_and_audit(state, agent_name, "plan_investigation", state["investigation_id"])

    raw_input = {
        "request": state["request"],
        "batch_id": state["batch_id"],
        "total_events": len(state.get("logs", [])),
        "detections_count": len(state.get("detections", [])),
        "severity_summary": {
            sev: sum(1 for d in state.get("detections", []) if d.get("severity") == sev)
            for sev in ("critical", "high", "medium", "low")
        },
    }
    minimized = minimize_for_agent(agent_name, raw_input)
    masked_input, _ = mask_pii(minimized)

    plan = [
        "1. Orchestrator: Scope investigation and dispatch parallel telemetry analysis.",
        "2. Threat Detection & Log Analysis (Parallel): Correlate rule hits, ML anomaly scores, and event timelines.",
        "3. Threat Intelligence: Enrich masked indicators with strict provenance labeling.",
        "4. Investigation: Synthesize structured 6-part finding using sanitized data.",
        "5. Verification: Validate evidence sufficiency (up to 2 bounded retries if weak).",
        "6. Ethics & Policy: Enforce forbidden-action rules, verify PII masking, and queue for human approval.",
    ]
    output = {"plan": plan, "data_label": state["data_label"]}
    dur = int((time.monotonic() - t0) * 1000)
    record = await _record_agent_execution(state, agent_name, task, masked_input, output, dur)

    return {
        "plan": plan,
        "current_node": agent_name,
        "agent_records": {agent_name: record},
        "execution_trace": [{"node": agent_name, "status": "completed", "duration_ms": dur}],
    }


async def threat_detection_node(state: InvestigationState) -> Dict[str, Any]:
    t0 = time.monotonic()
    agent_name = "threat_detection"
    task = "Aggregate rule signatures and Isolation Forest anomaly scores."
    await _guard_and_audit(state, agent_name, "run_detection", state["batch_id"] or "all_batches")

    detections = state.get("detections", [])
    raw_input = {
        "batch_id": state["batch_id"],
        "detections": [
            {
                "detection_id": d.get("detection_id"),
                "severity": d.get("severity"),
                "risk_score": d.get("risk_score"),
                "anomaly_score": d.get("anomaly_score"),
                "rule_hits": d.get("rule_hits", []),
                "event_type": d.get("event_type"),
            }
            for d in detections[:15]
        ],
    }
    minimized = minimize_for_agent(agent_name, raw_input)
    masked_input, _ = mask_pii(minimized)

    rule_counts: Dict[str, int] = {}
    for d in detections:
        for r in d.get("rule_hits", []):
            rule_counts[r] = rule_counts.get(r, 0) + 1

    max_risk = max((float(d.get("risk_score", 0)) for d in detections), default=0.0)
    output = {
        "total_detections": len(detections),
        "max_risk_score": max_risk,
        "rule_counts": rule_counts,
        "top_severities": sorted({d.get("severity", "info") for d in detections}),
    }
    dur = int((time.monotonic() - t0) * 1000)
    record = await _record_agent_execution(state, agent_name, task, masked_input, output, dur)

    return {
        "detection_summary": output,
        "current_node": agent_name,
        "agent_records": {agent_name: record},
        "execution_trace": [{"node": agent_name, "status": "completed", "duration_ms": dur}],
    }


async def log_analysis_node(state: InvestigationState) -> Dict[str, Any]:
    t0 = time.monotonic()
    agent_name = "log_analysis"
    task = "Extract sanitized event timeline, targeted ports, and geographic distribution."
    await _guard_and_audit(state, agent_name, "extract_timeline", state["batch_id"] or "all_batches")

    logs = state.get("logs", [])
    raw_input = {
        "batch_id": state["batch_id"],
        "logs": [
            {
                "timestamp": l.get("timestamp"),
                "event_type": l.get("event_type"),
                "status": l.get("status"),
                "dest_port": l.get("dest_port"),
                "geo_location": l.get("geo_location"),
                "notes": l.get("notes", ""),
            }
            for l in logs[:25]
        ],
    }
    minimized = minimize_for_agent(agent_name, raw_input)
    masked_input, _ = mask_pii(minimized)

    failed_count = sum(1 for l in logs if l.get("status") in {"failed", "failure", "denied"})
    ports = sorted({int(l.get("dest_port", 0)) for l in logs if int(l.get("dest_port", 0)) > 0})
    geos = sorted({str(l.get("geo_location", "UNKNOWN")) for l in logs})
    timestamps = sorted([l.get("timestamp", "") for l in logs if l.get("timestamp")])

    output = {
        "total_logs_reviewed": len(logs),
        "failed_events": failed_count,
        "distinct_dest_ports": ports,
        "geo_locations": geos,
        "window_start": timestamps[0] if timestamps else "",
        "window_end": timestamps[-1] if timestamps else "",
    }
    dur = int((time.monotonic() - t0) * 1000)
    record = await _record_agent_execution(state, agent_name, task, masked_input, output, dur)

    return {
        "log_timeline": output,
        "current_node": agent_name,
        "agent_records": {agent_name: record},
        "execution_trace": [{"node": agent_name, "status": "completed", "duration_ms": dur}],
    }


async def threat_intelligence_node(state: InvestigationState) -> Dict[str, Any]:
    t0 = time.monotonic()
    agent_name = "threat_intelligence"
    task = "Evaluate IOCs with strict provenance labeling ('Verified external' vs 'Unverified observation')."
    await _guard_and_audit(state, agent_name, "lookup_ioc", state["investigation_id"])

    detections = state.get("detections", [])
    unique_ips = sorted({d.get("source_ip", "") for d in detections if d.get("source_ip")})
    raw_input = {
        "indicators": [{"source_ip": ip, "event_type": "auth_or_probe"} for ip in unique_ips[:10]],
    }
    minimized = minimize_for_agent(agent_name, raw_input)
    masked_input, _ = mask_pii(minimized)

    output = await lookup_threat_intel(unique_ips)

    dur = int((time.monotonic() - t0) * 1000)
    record = await _record_agent_execution(state, agent_name, task, masked_input, output, dur)

    return {
        "threat_intel": output,
        "current_node": agent_name,
        "agent_records": {agent_name: record},
        "execution_trace": [{"node": agent_name, "status": "completed", "duration_ms": dur}],
    }


async def investigation_node(state: InvestigationState) -> Dict[str, Any]:
    t0 = time.monotonic()
    agent_name = "investigation"
    retry_num = state.get("retry_count", 0)
    task = f"Synthesize structured security finding (attempt {retry_num + 1})."
    await _guard_and_audit(state, agent_name, "synthesize_finding", state["investigation_id"])

    detections = state.get("detections", [])
    known_usernames = {d.get("username", "") for d in detections if d.get("username")}
    raw_input = {
        "request": state["request"],
        "detections": [
            {
                "event_type": d.get("event_type"),
                "severity": d.get("severity"),
                "risk_score": d.get("risk_score"),
                "rule_hits": d.get("rule_hits"),
                "evidence": d.get("evidence"),
                "username": d.get("username"),
                "source_ip": d.get("source_ip"),
            }
            for d in detections[:10]
        ],
        "timeline_summary": state.get("log_timeline", {}),
        "threat_intel": state.get("threat_intel", {}),
        "similar_incidents": search_similar_incidents(state["request"], top_k=3),
    }
    minimized = minimize_for_agent(agent_name, raw_input)
    masked_input, _ = mask_pii(minimized, known_usernames=known_usernames)

    structured_out, llm_meta = await _llm_client.generate_structured(
        task_instruction=(
            f"Investigate request: {state['request']}. "
            f"Retry iteration: {retry_num}. Provide thorough supporting evidence."
        ),
        untrusted_data=raw_input,
        response_model=StructuredFindingOutput,
        agent_name=agent_name,
        known_usernames=known_usernames,
    )

    finding_dict = structured_out.model_dump()
    # Enrich evidence with deterministic detection summary if available
    det_summary = state.get("detection_summary", {})
    if det_summary.get("rule_counts"):
        finding_dict["supporting_evidence"].append(
            f"Rule engine summary: {det_summary['rule_counts']} (max risk {det_summary.get('max_risk_score', 0)}/100)."
        )
    finding_dict["llm_meta"] = llm_meta
    finding_dict["data_label"] = state["data_label"]

    dur = int((time.monotonic() - t0) * 1000)
    record = await _record_agent_execution(state, agent_name, task, masked_input, finding_dict, dur)

    return {
        "finding": finding_dict,
        "current_node": agent_name,
        "agent_records": {agent_name: record},
        "execution_trace": [{"node": agent_name, "status": "completed", "duration_ms": dur}],
    }


async def verification_node(state: InvestigationState) -> Dict[str, Any]:
    t0 = time.monotonic()
    agent_name = "verification"
    retry_count = state.get("retry_count", 0)
    task = "Verify finding completeness and evidence sufficiency."
    await _guard_and_audit(state, agent_name, "verify_evidence", state["investigation_id"])

    finding = state.get("finding", {})
    raw_input = {
        "finding": finding,
        "evidence": finding.get("supporting_evidence", []),
        "confidence": finding.get("confidence_level", "low"),
        "retry_count": retry_count,
    }
    minimized = minimize_for_agent(agent_name, raw_input)
    masked_input, _ = mask_pii(minimized)

    evidence_list = finding.get("supporting_evidence", [])
    confidence = finding.get("confidence_level", "low")
    has_all_fields = all(
        bool(finding.get(k))
        for k in (
            "what_happened",
            "supporting_evidence",
            "why_suspicious",
            "confidence_level",
            "possible_false_positives",
            "recommended_next_steps",
        )
    )
    sufficient = has_all_fields and len(evidence_list) >= 2 and confidence in {"high", "medium"}

    if not sufficient and retry_count < 2:
        next_retry = retry_count + 1
        decision_msg = f"Weak evidence detected; looping back to Investigation (retry {next_retry}/2)."
        evidence_sufficient = False
    else:
        next_retry = retry_count
        decision_msg = "Evidence verified sufficient for Ethics & Policy review."
        evidence_sufficient = True

    output = {
        "evidence_sufficient": evidence_sufficient,
        "retry_count": next_retry,
        "reason": decision_msg,
    }
    dur = int((time.monotonic() - t0) * 1000)
    record = await _record_agent_execution(state, agent_name, task, masked_input, output, dur)

    return {
        "verification": output,
        "evidence_sufficient": evidence_sufficient,
        "retry_count": next_retry,
        "current_node": agent_name,
        "agent_records": {agent_name: record},
        "execution_trace": [{"node": agent_name, "status": "completed", "duration_ms": dur}],
    }


async def ethics_policy_node(state: InvestigationState) -> Dict[str, Any]:
    t0 = time.monotonic()
    agent_name = "ethics_policy"
    task = "Verify policy compliance, PII masking, forbidden-action exclusion, and queue for human approval."
    await _guard_and_audit(state, agent_name, "evaluate_policy", state["investigation_id"])

    finding = state.get("finding", {})
    steps = finding.get("recommended_next_steps", [])
    raw_input = {
        "finding": finding,
        "recommended_next_steps": steps,
        "policy_checks": list(FORBIDDEN_ACTIONS),
        "pii_masked": True,
    }
    minimized = minimize_for_agent(agent_name, raw_input)
    masked_input, _ = mask_pii(minimized)

    # Ensure no forbidden action is auto-executed or recommended as automated action
    violations: List[str] = []
    for step in steps:
        lowered = step.lower()
        for forbidden in FORBIDDEN_ACTIONS:
            if forbidden.replace("_", " ") in lowered or forbidden in lowered:
                violations.append(f"Step references restricted action '{forbidden}': {step}")

    await _guard_and_audit(state, agent_name, "queue_for_approval", state["investigation_id"])

    db = get_db()
    now_iso = datetime.now(timezone.utc).isoformat()
    report_id = f"rep_{uuid.uuid4().hex[:10]}"
    approval_id = f"apr_{uuid.uuid4().hex[:10]}"

    report_doc = {
        "report_id": report_id,
        "investigation_id": state["investigation_id"],
        "batch_id": state["batch_id"],
        "title": f"CyberMind Incident Report: {state['request'][:80]}",
        "created_by": state["requested_by"],
        "created_at": now_iso,
        "severity": (
            "high"
            if state.get("detection_summary", {}).get("max_risk_score", 0) >= 65
            else "medium"
        ),
        "finding": finding,
        "threat_intel": state.get("threat_intel", {}),
        "detection_summary": state.get("detection_summary", {}),
        "log_timeline": state.get("log_timeline", {}),
        "policy_violations": violations,
        "approval_status": "pending",
        "is_demo": state["is_demo"],
        "data_label": state["data_label"],
    }
    await db["incident_reports"].insert_one(report_doc)
    index_incident_summary(
        incident_id=report_id,
        summary_text=f"{report_doc['title']} | {finding.get('what_happened', '')}",
        metadata={
            "severity": report_doc["severity"],
            "data_label": state["data_label"],
            "created_at": now_iso,
        },
    )

    approval_doc = {
        "approval_id": approval_id,
        "investigation_id": state["investigation_id"],
        "report_id": report_id,
        "requested_by": state["requested_by"],
        "created_at": now_iso,
        "status": "pending",
        "finding_summary": finding.get("what_happened", ""),
        "recommended_next_steps": steps,
        "confidence_level": finding.get("confidence_level", "medium"),
        "decision_reason": "",
        "decided_by": None,
        "decided_at": None,
        "is_demo": state["is_demo"],
        "data_label": state["data_label"],
    }
    await db["approvals"].insert_one(approval_doc)

    output = {
        "policy_passed": len(violations) == 0,
        "violations": violations,
        "report_id": report_id,
        "approval_id": approval_id,
        "approval_status": "pending",
    }
    dur = int((time.monotonic() - t0) * 1000)
    record = await _record_agent_execution(state, agent_name, task, masked_input, output, dur)

    return {
        "ethics_decision": output,
        "report_id": report_id,
        "approval_id": approval_id,
        "status": "completed",
        "current_node": agent_name,
        "agent_records": {agent_name: record},
        "execution_trace": [{"node": agent_name, "status": "completed", "duration_ms": dur}],
    }
