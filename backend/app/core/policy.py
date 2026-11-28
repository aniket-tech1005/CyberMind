from typing import Any, Dict, FrozenSet, Optional, Set
from app.models.schemas import PolicyCheckResult, Role

# Permanently forbidden actions for ALL users (including admin) and ALL agents.
# CyberMind is strictly advisory; humans execute changes outside the platform.
FORBIDDEN_ACTIONS: FrozenSet[str] = frozenset(
    {
        "block_ip",
        "delete_files",
        "disable_accounts",
        "modify_infrastructure",
    }
)

# Per-role allowed actions
ROLE_PERMISSIONS: Dict[str, Set[str]] = {
    Role.ADMIN.value: {
        "view_dashboard",
        "view_logs",
        "upload_logs",
        "run_detection",
        "run_investigation",
        "view_investigations",
        "approve_finding",
        "reject_finding",
        "request_more_investigation",
        "export_report",
        "manage_agents",
        "view_policies",
        "view_audit",
        "verify_audit",
        "manage_settings",
    },
    Role.ANALYST.value: {
        "view_dashboard",
        "view_logs",
        "upload_logs",
        "run_detection",
        "run_investigation",
        "view_investigations",
        "approve_finding",
        "reject_finding",
        "request_more_investigation",
        "export_report",
        "view_policies",
        "view_audit",
        "verify_audit",
    },
    Role.VIEWER.value: {
        "view_dashboard",
        "view_logs",
        "view_investigations",
        "export_report",
        "view_policies",
        "view_audit",
    },
}

# Per-agent allowed actions (principle of least privilege)
AGENT_PERMISSIONS: Dict[str, Set[str]] = {
    "orchestrator": {
        "plan_investigation",
        "delegate_task",
        "run_investigation",
    },
    "threat_detection": {
        "run_detection",
        "read_sanitized_logs",
    },
    "log_analysis": {
        "read_sanitized_logs",
        "extract_timeline",
    },
    "threat_intelligence": {
        "lookup_ioc",
        "label_intel",
    },
    "investigation": {
        "synthesize_finding",
        "search_similar_incidents",
    },
    "verification": {
        "verify_evidence",
        "request_more_investigation",
    },
    "ethics_policy": {
        "evaluate_policy",
        "check_pii_masking",
        "queue_for_approval",
    },
}


def check_policy(
    user: Optional[Dict[str, Any]],
    agent: Optional[str],
    action: str,
    resource: str,
) -> PolicyCheckResult:
    """
    Deterministic policy engine evaluated before every sensitive operation.
    Returns allow/deny with an explicit human-readable reason.
    """
    normalized_action = action.strip().lower()
    user_role = user.get("role") if user else None

    # 1. Hard-deny forbidden actions for everyone (users and agents)
    if normalized_action in FORBIDDEN_ACTIONS:
        return PolicyCheckResult(
            allow=False,
            reason=(
                f"Action '{normalized_action}' is permanently forbidden by CyberMind "
                "Ethical AI Policy. The platform is advisory-only; humans must execute "
                "infrastructure or account changes outside the system."
            ),
            action=normalized_action,
            resource=resource,
            agent=agent,
            user_role=user_role,
        )

    # 2. Enforce user RBAC if a user context is present
    if user is not None:
        if not user.get("is_active", False):
            return PolicyCheckResult(
                allow=False,
                reason="User account is inactive.",
                action=normalized_action,
                resource=resource,
                agent=agent,
                user_role=user_role,
            )
        allowed_for_role = ROLE_PERMISSIONS.get(str(user_role), set())
        if normalized_action not in allowed_for_role:
            return PolicyCheckResult(
                allow=False,
                reason=f"Role '{user_role}' is not permitted to perform '{normalized_action}' on '{resource}'.",
                action=normalized_action,
                resource=resource,
                agent=agent,
                user_role=user_role,
            )

    # 3. Enforce per-agent permissions if an agent context is present
    if agent is not None:
        normalized_agent = agent.strip().lower()
        if normalized_agent not in AGENT_PERMISSIONS:
            return PolicyCheckResult(
                allow=False,
                reason=f"Unknown agent '{normalized_agent}' denied by default.",
                action=normalized_action,
                resource=resource,
                agent=normalized_agent,
                user_role=user_role,
            )
        if normalized_action not in AGENT_PERMISSIONS[normalized_agent]:
            return PolicyCheckResult(
                allow=False,
                reason=f"Agent '{normalized_agent}' is not permitted to perform '{normalized_action}'.",
                action=normalized_action,
                resource=resource,
                agent=normalized_agent,
                user_role=user_role,
            )

    if user is None and agent is None:
        return PolicyCheckResult(
            allow=False,
            reason="Missing actor context (user or agent).",
            action=normalized_action,
            resource=resource,
            agent=agent,
            user_role=user_role,
        )

    return PolicyCheckResult(
        allow=True,
        reason=f"Action '{normalized_action}' permitted on '{resource}'.",
        action=normalized_action,
        resource=resource,
        agent=agent,
        user_role=user_role,
    )
