from typing import Any, Dict, List
from langgraph.graph import END, StateGraph
from app.agents.nodes import (
    ethics_policy_node,
    investigation_node,
    log_analysis_node,
    orchestrator_node,
    threat_detection_node,
    threat_intelligence_node,
    verification_node,
)
from app.agents.state import InvestigationState


def _verification_router(state: InvestigationState) -> str:
    if not state.get("evidence_sufficient", True) and state.get("retry_count", 0) <= 2:
        return "investigation"
    return "ethics_policy"


def build_investigation_graph():
    """
    Build and compile the 7-agent LangGraph StateGraph:
    Orchestrator -> (Threat Detection + Log Analysis in parallel) -> Threat Intelligence
    -> Investigation -> Verification -> [weak evidence: loop back, max 2 retries]
    -> Ethics & Policy -> END
    """
    builder = StateGraph(InvestigationState)

    builder.add_node("orchestrator", orchestrator_node)
    builder.add_node("threat_detection", threat_detection_node)
    builder.add_node("log_analysis", log_analysis_node)
    builder.add_node("threat_intelligence", threat_intelligence_node)
    builder.add_node("investigation", investigation_node)
    builder.add_node("verification", verification_node)
    builder.add_node("ethics_policy", ethics_policy_node)

    builder.set_entry_point("orchestrator")

    # Parallel fan-out from Orchestrator to Threat Detection + Log Analysis
    builder.add_edge("orchestrator", "threat_detection")
    builder.add_edge("orchestrator", "log_analysis")

    # Fan-in to Threat Intelligence
    builder.add_edge("threat_detection", "threat_intelligence")
    builder.add_edge("log_analysis", "threat_intelligence")

    builder.add_edge("threat_intelligence", "investigation")
    builder.add_edge("investigation", "verification")

    builder.add_conditional_edges(
        "verification",
        _verification_router,
        {
            "investigation": "investigation",
            "ethics_policy": "ethics_policy",
        },
    )
    builder.add_edge("ethics_policy", END)

    return builder.compile()


investigation_graph = build_investigation_graph()

GRAPH_TOPOLOGY_EDGES = [
    {"from": "orchestrator", "to": "threat_detection", "label": "parallel"},
    {"from": "orchestrator", "to": "log_analysis", "label": "parallel"},
    {"from": "threat_detection", "to": "threat_intelligence", "label": "join"},
    {"from": "log_analysis", "to": "threat_intelligence", "label": "join"},
    {"from": "threat_intelligence", "to": "investigation", "label": "enrich"},
    {"from": "investigation", "to": "verification", "label": "verify"},
    {"from": "verification", "to": "investigation", "label": "retry (max 2)"},
    {"from": "verification", "to": "ethics_policy", "label": "approved"},
]

AGENT_NODE_ORDER = [
    "orchestrator",
    "threat_detection",
    "log_analysis",
    "threat_intelligence",
    "investigation",
    "verification",
    "ethics_policy",
]


def build_graph_visualization(inv_doc: Dict[str, Any]) -> Dict[str, Any]:
    agent_records = inv_doc.get("agent_records", {})
    inv_status = inv_doc.get("status", "running")
    current_node = inv_doc.get("current_node", "")

    nodes: List[Dict[str, Any]] = []
    for name in AGENT_NODE_ORDER:
        rec = agent_records.get(name)
        if rec:
            node_status = rec.get("status", "completed")
        elif inv_status == "running" and current_node == name:
            node_status = "running"
        else:
            node_status = "pending"

        nodes.append(
            {
                "id": name,
                "label": name.replace("_", " ").title(),
                "status": node_status,
                "assigned_task": rec.get("assigned_task", "") if rec else "",
            }
        )

    return {
        "investigation_id": inv_doc["investigation_id"],
        "status": inv_status,
        "retry_count": inv_doc.get("retry_count", 0),
        "nodes": nodes,
        "edges": GRAPH_TOPOLOGY_EDGES,
    }
