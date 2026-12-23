import json
import math
from typing import Any
import networkx as nx


# Базовая стоимость (риск/сложность отключения) для типовых связей Active Directory.
# Чем выше cost, тем «дороже» или болезненнее для работы сети убрать это право.
DEFAULT_RELATION_COST: dict[str, float] = {
    "MemberOf": 1.2,
    "CanRDP": 2.0,
    "AdminTo": 2.5,
    "HasSession": 2.5,
    "WriteDACL": 3.0,
    "GenericAll": 3.5,
    "AllowedToDelegate": 4.0,
    "DCSync": 5.0,
    "PrimaryGroup": 5.0,
    "GenericWrite": 3.0,
    "WriteOwner": 3.0,
    "Owns": 3.0,
    "AllExtendedRights": 3.0,
    "AllowedToAct": 3.0,
    "DumpSMSAPassword": 3.0,
    "HasSIDHistory": 3.5,
    "CoerceToTGT": 4.0,
    "CanPSRemote": 2.0,
    "ExecuteDCOM": 2.0,
}


MAX_EDGE_COST = 1e6


def _edge_cost(value: Any) -> float:
    """A cost from outside must be a finite number: the strategies and the solver divide and sum it."""
    try:
        cost = float(value)
    except (TypeError, ValueError, OverflowError):
        cost = math.nan
    if not 0 < cost <= MAX_EDGE_COST:  # also rejects NaN and Infinity
        raise ValueError(f"edge cost must be above 0 and at most {MAX_EDGE_COST:g}")
    return cost


def _extract_name(item: dict[str, Any], fallback: str) -> str:
    """Достаёт читаемое имя объекта из структуры BloodHound JSON."""
    props = item.get("Properties") or item.get("properties") or {}
    return (
        props.get("name")
        or props.get("samaccountname")
        or item.get("ObjectIdentifier")
        or item.get("id")
        or fallback
    )


def _extract_owned(item: dict[str, Any]) -> bool:
    """Извлекает флаг owned из верхнего уровня узла или Properties."""
    props = item.get("Properties") or item.get("properties") or {}
    val = item.get("owned")
    if val is None:
        val = props.get("owned")
    if isinstance(val, str):
        return val.strip().lower() == "true"
    return bool(val)


def get_owned_nodes(g: nx.DiGraph, target_label: str | None = None) -> list[str]:
    """Возвращает отсортированный список узлов с флагом owned=True."""
    return sorted(
        node
        for node, attrs in g.nodes(data=True)
        if attrs.get("owned") and node != target_label
    )


def _normalize_target_name(name: str, target_label: str) -> str:
    """Приводит группы вроде DOMAIN ADMINS@CORP.LOCAL к единому целевому узлу."""
    upper_name = name.upper()
    if upper_name.startswith("DOMAIN ADMINS@") or upper_name == "DOMAIN ADMINS":
        return target_label
    return name


def _is_disabled(item: dict[str, Any]) -> bool:
    props = item.get("Properties") or item.get("properties") or {}
    return str(item.get("enabled", props.get("enabled"))).lower() == "false"


def _mark_privileged(g: nx.DiGraph, target_label: str) -> nx.DiGraph:
    """A user who is in the target group is an administrator already: keep that membership."""
    for user, _, data in g.in_edges(target_label, data=True):
        if data.get("relation") == "MemberOf" and g.nodes[user].get("role") == "user":
            g.nodes[user]["privileged"] = True
            data["protected"] = True
    return g


def load_bloodhound_json(
    data: dict[str, Any],
    target_label: str = "DOMAIN_ADMINS",
    relation_costs: dict[str, float] | None = None,
) -> nx.DiGraph:
    """
    Преобразует словарь из BloodHound JSON в направленный граф NetworkX.
    Поддерживает:
      1) Стандартные выгрузки BloodHound/SharpHound (users, groups, computers, domains)
      2) Универсальный формат {"nodes": [...], "edges": [...]}
    """
    costs = relation_costs or DEFAULT_RELATION_COST
    g = nx.DiGraph()
    g.add_node(target_label, role="target")

    # 1. Универсальный формат {"nodes": [{"id": ...}], "edges": [{"source": ..., "target": ..., "relation": ..., "cost": ...}]}
    if isinstance(data.get("nodes"), list) and isinstance(data.get("edges"), list):
        for idx, node in enumerate(data["nodes"]):
            node_id = str(node.get("id") or node.get("name") or f"node_{idx}")
            node_id = _normalize_target_name(node_id, target_label)
            g.add_node(
                node_id,
                role=str(node.get("role", "entity")),
                owned=_extract_owned(node) if node_id != target_label else False,
            )
            if _is_disabled(node):
                g.nodes[node_id]["enabled"] = False

        for edge in data["edges"]:
            src = _normalize_target_name(str(edge["source"]), target_label)
            dst = _normalize_target_name(str(edge["target"]), target_label)
            rel = str(edge.get("relation") or edge.get("kind") or "GenericAll")
            cost = _edge_cost(edge.get("cost", costs.get(rel, 2.5)))
            if src != dst:
                g.add_edge(src, dst, relation=rel, cost=cost)
                # an edge the user says cannot be removed: the strategies never cut it
                if any(str(edge.get(flag)).lower() == "true" for flag in ("protected", "immutable")):
                    g.edges[src, dst]["protected"] = True
        return _mark_privileged(g, target_label)

    # 2. Стандартная структура BloodHound (users / groups / computers)
    collections = [
        ("users", "user"),
        ("groups", "group"),
        ("computers", "computer"),
    ]

    for key, role in collections:
        raw_list = data.get(key)
        if not isinstance(raw_list, list):
            continue

        for idx, obj in enumerate(raw_list):
            if not isinstance(obj, dict):
                continue

            node_name = _extract_name(obj, f"{role}_{idx}")
            node_name = _normalize_target_name(node_name, target_label)
            g.add_node(
                node_name,
                role=role,
                owned=_extract_owned(obj) if node_name != target_label else False,
            )
            if _is_disabled(obj):
                g.nodes[node_name]["enabled"] = False

            # Членство в группах / локальные админы / сессии / ACE
            for ace in obj.get("Aces") or []:
                if not isinstance(ace, dict):
                    continue
                rel = str(ace.get("RightName") or "GenericAll")
                principal_name = str(
                    ace.get("PrincipalName")
                    or ace.get("PrincipalSID")
                    or "unknown_principal"
                )
                principal_name = _normalize_target_name(principal_name, target_label)
                cost = _edge_cost(costs.get(rel, 2.5))
                if principal_name != node_name:
                    g.add_edge(principal_name, node_name, relation=rel, cost=cost)

            # Группы (Members)
            for member in obj.get("Members") or []:
                if not isinstance(member, dict):
                    continue
                member_name = _extract_name(member, "member")
                member_name = _normalize_target_name(member_name, target_label)
                cost = _edge_cost(costs.get("MemberOf", 1.2))
                if member_name != node_name:
                    g.add_edge(member_name, node_name, relation="MemberOf", cost=cost)

            # Сессии на компьютерах (Sessions)
            sessions_obj = obj.get("Sessions") or {}
            session_items = (
                sessions_obj.get("Items")
                if isinstance(sessions_obj, dict)
                else sessions_obj
            )
            if isinstance(session_items, list):
                for sess in session_items:
                    if not isinstance(sess, dict):
                        continue
                    user_name = str(
                        sess.get("UserName") or sess.get("ComputerName") or ""
                    )
                    if user_name:
                        user_name = _normalize_target_name(user_name, target_label)
                        cost = _edge_cost(costs.get("HasSession", 2.5))
                        if node_name != user_name:
                            g.add_edge(
                                node_name, user_name, relation="HasSession", cost=cost
                            )

    return _mark_privileged(g, target_label)


def parse_uploaded_json_bytes(raw_bytes: bytes) -> dict[str, Any]:
    """Безопасно парсит сырые байты загруженного JSON-файла."""
    decoded = raw_bytes.decode("utf-8-sig")
    parsed = json.loads(decoded)
    # JSON may escape an unpaired surrogate, which no later UTF-8 output can encode
    json.dumps(parsed, ensure_ascii=False).encode("utf-8")
    if not isinstance(parsed, dict):
        raise ValueError("Корневой элемент JSON должен быть объектом ({...}).")
    return parsed