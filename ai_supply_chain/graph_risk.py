"""Model dependency and fine-tuning lineage risk propagation using NetworkX."""

from __future__ import annotations

from typing import Any

import networkx as nx

DEFAULT_RELATION_ATTENUATION: dict[str, float] = {
    "DEPLOYED_TO": 0.95,
    "FINETUNED_FROM": 0.90,
    "DEPENDS_ON": 0.85,
    "TRAINED_ON": 0.80,
}


def add_artifact_node(
    graph: nx.DiGraph,
    node_id: str,
    node_type: str = "base_model",
    intrinsic_risk: float = 0.0,
    artifact_path: str | None = None,
    **metadata: Any,
) -> None:
    """Add or update an AI supply-chain artifact or endpoint node."""
    clamped = float(min(100.0, max(0.0, intrinsic_risk)))
    graph.add_node(
        node_id,
        node_type=node_type,
        intrinsic_risk=clamped,
        propagated_risk=clamped,
        artifact_path=artifact_path,
        metadata=dict(metadata),
    )


def add_lineage_edge(
    graph: nx.DiGraph,
    upstream: str,
    downstream: str,
    relation: str = "FINETUNED_FROM",
    attenuation: float | None = None,
) -> None:
    """Add a directed lineage edge from an upstream artifact to a downstream consumer."""
    if upstream not in graph:
        add_artifact_node(graph, upstream)
    if downstream not in graph:
        add_artifact_node(graph, downstream)

    factor = (
        float(attenuation)
        if attenuation is not None
        else DEFAULT_RELATION_ATTENUATION.get(relation, 0.85)
    )
    factor = float(min(1.0, max(0.0, factor)))
    graph.add_edge(upstream, downstream, relation=relation, attenuation=factor)


def propagate_risk(graph: nx.DiGraph, max_iterations: int = 100) -> dict[str, float]:
    """Propagate intrinsic supply-chain risk from upstream artifacts to downstream endpoints."""
    propagated: dict[str, float] = {
        node: float(min(100.0, max(0.0, data.get("intrinsic_risk", 0.0))))
        for node, data in graph.nodes(data=True)
    }
    origin_parent: dict[str, str | None] = {node: None for node in graph.nodes}

    def _update_node(node: str) -> bool:
        changed = False
        best_score = propagated[node]
        best_parent = origin_parent[node]
        for upstream in graph.predecessors(node):
            edge_data = graph.get_edge_data(upstream, node) or {}
            attenuation = float(edge_data.get("attenuation", 0.85))
            inherited = round(propagated[upstream] * attenuation, 2)
            if inherited > best_score:
                best_score = min(100.0, inherited)
                best_parent = upstream
                changed = True
        propagated[node] = best_score
        origin_parent[node] = best_parent
        return changed

    if nx.is_directed_acyclic_graph(graph):
        for node in nx.topological_sort(graph):
            _update_node(node)
    else:
        for _ in range(max_iterations):
            any_changed = False
            for node in graph.nodes:
                if _update_node(node):
                    any_changed = True
            if not any_changed:
                break

    for node, score in propagated.items():
        graph.nodes[node]["propagated_risk"] = round(score, 2)
        graph.nodes[node]["risk_parent"] = origin_parent[node]

    return {node: round(score, 2) for node, score in propagated.items()}


def trace_risk_origin(graph: nx.DiGraph, target_node: str) -> dict[str, Any]:
    """Trace the highest-risk upstream lineage chain feeding into target_node."""
    if target_node not in graph:
        raise KeyError(f"Node not found in lineage graph: {target_node}")

    if "propagated_risk" not in graph.nodes[target_node]:
        propagate_risk(graph)

    chain: list[str] = [target_node]
    cursor = target_node
    visited = {target_node}
    while True:
        parent = graph.nodes[cursor].get("risk_parent")
        if not parent or parent in visited:
            break
        chain.append(parent)
        visited.add(parent)
        cursor = parent

    chain.reverse()
    return {
        "target": target_node,
        "propagated_risk": graph.nodes[target_node].get("propagated_risk", 0.0),
        "root_origin": chain[0],
        "root_intrinsic_risk": graph.nodes[chain[0]].get("intrinsic_risk", 0.0),
        "lineage_path": chain,
    }


def get_compromised_endpoints(
    graph: nx.DiGraph,
    threshold: float = 45.0,
) -> list[dict[str, Any]]:
    """Return deployed endpoints whose propagated risk meets or exceeds threshold."""
    propagate_risk(graph)
    compromised: list[dict[str, Any]] = []

    for node, data in graph.nodes(data=True):
        if data.get("node_type") != "endpoint":
            continue
        score = float(data.get("propagated_risk", 0.0))
        if score >= threshold:
            trace = trace_risk_origin(graph, node)
            compromised.append(
                {
                    "endpoint": node,
                    "propagated_risk": score,
                    "intrinsic_risk": float(data.get("intrinsic_risk", 0.0)),
                    "root_origin": trace["root_origin"],
                    "lineage_path": trace["lineage_path"],
                }
            )

    compromised.sort(key=lambda item: item["propagated_risk"], reverse=True)
    return compromised


def build_sample_lineage_graph() -> nx.DiGraph:
    """Build a reproducible sample AI model supply-chain lineage graph."""
    g = nx.DiGraph()
    add_artifact_node(g, "pkg:torch==2.3.1", node_type="dependency", intrinsic_risk=5.0)
    add_artifact_node(g, "pkg:torchh-unpinned", node_type="dependency", intrinsic_risk=85.0)
    add_artifact_node(g, "base:llama-3-8b.safetensors", node_type="base_model", intrinsic_risk=5.0)
    add_artifact_node(g, "base:legacy-bert.pkl", node_type="base_model", intrinsic_risk=90.0)
    add_artifact_node(g, "adapter:support-lora", node_type="adapter", intrinsic_risk=10.0)
    add_artifact_node(g, "adapter:internal-rag-lora", node_type="adapter", intrinsic_risk=5.0)
    add_artifact_node(g, "endpoint:support-copilot", node_type="endpoint", intrinsic_risk=0.0)
    add_artifact_node(g, "endpoint:legacy-classifier", node_type="endpoint", intrinsic_risk=0.0)

    add_lineage_edge(g, "pkg:torch==2.3.1", "base:llama-3-8b.safetensors", relation="DEPENDS_ON")
    add_lineage_edge(g, "base:llama-3-8b.safetensors", "adapter:support-lora", relation="FINETUNED_FROM")
    add_lineage_edge(g, "adapter:support-lora", "endpoint:support-copilot", relation="DEPLOYED_TO")

    add_lineage_edge(g, "pkg:torchh-unpinned", "base:legacy-bert.pkl", relation="DEPENDS_ON")
    add_lineage_edge(g, "base:legacy-bert.pkl", "adapter:internal-rag-lora", relation="FINETUNED_FROM")
    add_lineage_edge(g, "adapter:internal-rag-lora", "endpoint:legacy-classifier", relation="DEPLOYED_TO")
    return g
