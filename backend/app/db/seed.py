from motor.motor_asyncio import AsyncIOMotorDatabase
from app.core.audit import log_audit_event
from app.core.policy import AGENT_PERMISSIONS
from app.core.security import hash_password
from app.models.schemas import Role

AGENT_DESCRIPTIONS = {
    "orchestrator": "Coordinates the investigation plan and delegates tasks across specialist agents.",
    "threat_detection": "Evaluates rule-based signatures and Isolation Forest anomaly scores.",
    "log_analysis": "Constructs sanitized event timelines and extracts port/geo patterns.",
    "threat_intelligence": "Checks indicators against external threat intel with strict provenance labeling.",
    "investigation": "Synthesizes evidence into structured security findings using masked telemetry.",
    "verification": "Validates evidence sufficiency and triggers bounded retries (max 2) if weak.",
    "ethics_policy": "Enforces deterministic policy rules, PII masking, and queues findings for human approval.",
}

DEMO_USERS = [
    {
        "username": "admin",
        "email": "admin@cybermind.local",
        "password": "Admin@CyberMind2026!",
        "role": Role.ADMIN.value,
        "is_active": True,
        "is_demo": True,
    },
    {
        "username": "analyst",
        "email": "analyst@cybermind.local",
        "password": "Analyst@CyberMind2026!",
        "role": Role.ANALYST.value,
        "is_active": True,
        "is_demo": True,
    },
    {
        "username": "viewer",
        "email": "viewer@cybermind.local",
        "password": "Viewer@CyberMind2026!",
        "role": Role.VIEWER.value,
        "is_active": True,
        "is_demo": True,
    },
]


async def seed_database(db: AsyncIOMotorDatabase) -> None:
    """Idempotently seed demo users and genesis audit entry."""
    for u in DEMO_USERS:
        existing = await db["users"].find_one({"username": u["username"]})
        if not existing:
            await db["users"].insert_one(
                {
                    "username": u["username"],
                    "email": u["email"],
                    "hashed_password": hash_password(u["password"]),
                    "role": u["role"],
                    "is_active": u["is_active"],
                    "is_demo": u["is_demo"],
                }
            )

    audit_count = await db["audit_logs"].count_documents({})
    if audit_count == 0:
        await log_audit_event(
            db=db,
            actor_id="system",
            actor_role="system",
            action="system_initialize",
            resource="cybermind_platform",
            decision="allow",
            reason="Genesis audit log entry created during database seed.",
            metadata={"demo_seed": True},
        )

    for agent_name, desc in AGENT_DESCRIPTIONS.items():
        existing_agent = await db["agents"].find_one({"name": agent_name})
        if not existing_agent:
            await db["agents"].insert_one(
                {
                    "name": agent_name,
                    "display_name": agent_name.replace("_", " ").title(),
                    "description": desc,
                    "enabled": True,
                    "status": "idle",
                    "workload": 0,
                    "errors": 0,
                    "permissions": sorted(AGENT_PERMISSIONS.get(agent_name, set())),
                    "history": [],
                }
            )
