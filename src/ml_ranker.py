"""Feature-based edge risk scoring and supervised surrogate ranking for AD attack-path interdiction."""

from collections import Counter
import networkx as nx

try:
    from sklearn.ensemble import RandomForestRegressor

    HAS_SKLEARN = True
except ImportError:
    RandomForestRegressor = None
    HAS_SKLEARN = False


RELATION_RISK_MAP = {
    "DCSync": 5.0,
    "GenericAll": 4.0,
    "WriteDACL": 3.5,
    "AllowedToDelegate": 3.2,
    "HasSession": 2.5,
    "CanRDP": 2.0,
    "MemberOf": 1.2,
}


def extract_edge_features(g: nx.DiGraph, edge: tuple[str, str], hits: int = 0) -> dict:
    """Извлекает признаки ребра и связанных узлов для ML-модели."""
    u, v = edge
    edge_data = g.edges[edge]
    cost = float(edge_data.get("cost", 1.0))
    if cost <= 0:
        cost = 0.1

    rel = str(edge_data.get("relation", "Unknown"))
    rel_weight = float(RELATION_RISK_MAP.get(rel, 1.5))

    in_deg_u = float(g.in_degree(u))
    out_deg_v = float(g.out_degree(v))
    out_deg_u = float(g.out_degree(u))
    in_deg_v = float(g.in_degree(v))

    target_bonus = 2.0 if "DOMAIN_ADMINS" in v.upper() or "DC" in v.upper() else 0.0

    return {
        "u": u,
        "v": v,
        "relation": rel,
        "cost": cost,
        "hits": float(hits),
        "rel_weight": rel_weight,
        "in_deg_u": in_deg_u,
        "out_deg_u": out_deg_u,
        "in_deg_v": in_deg_v,
        "out_deg_v": out_deg_v,
        "target_bonus": target_bonus,
        "heuristic_ratio": float(hits) / cost,
    }


def _feature_vector(feat: dict) -> list[float]:
    return [
        feat["cost"],
        feat["hits"],
        feat["rel_weight"],
        feat["in_deg_u"],
        feat["out_deg_u"],
        feat["in_deg_v"],
        feat["out_deg_v"],
        feat["target_bonus"],
    ]


def _heuristic_score(feat: dict) -> float:
    """Резервный/базовый скор, если scikit-learn не установлен."""
    impact = (
        feat["hits"] * 1.5
        + feat["rel_weight"] * 1.2
        + feat["out_deg_v"] * 0.8
        + feat["target_bonus"]
    )
    return impact / feat["cost"]


class EdgeImpactRanker:
    """Supervised surrogate edge ranker using RandomForestRegressor over tabular structural features."""

    def __init__(self, n_estimators: int = 40, random_state: int = 42):
        self.n_estimators = n_estimators
        self.random_state = random_state
        self.model = None
        self.is_fitted = False

    def fit_from_graph(
        self, g: nx.DiGraph, target: str = "DOMAIN_ADMINS", max_paths: int = 200
    ) -> "EdgeImpactRanker":
        """Собирает обучающий таргет по путям атаки в текущем графе и обучает модель."""
        edge_hits = Counter()
        count = 0

        for node in g.nodes():
            if node == target:
                continue
            for path in nx.all_simple_paths(g, source=node, target=target):
                if len(path) > 1:
                    for i in range(len(path) - 1):
                        edge_hits[(path[i], path[i + 1])] += 1
                    count += 1
                    if count >= max_paths:
                        break
            if count >= max_paths:
                break

        edges_to_score = list(edge_hits.keys()) if edge_hits else list(g.edges())
        if not edges_to_score:
            self.is_fitted = False
            return self

        X = []
        y = []
        for edge in edges_to_score:
            hits = edge_hits.get(edge, 0)
            feat = extract_edge_features(g, edge, hits=hits)
            X.append(_feature_vector(feat))
            y.append(feat["heuristic_ratio"] + 0.1 * feat["rel_weight"])

        if HAS_SKLEARN and len(X) >= 3:
            reg = RandomForestRegressor(
                n_estimators=self.n_estimators,
                random_state=self.random_state,
                max_depth=5,
            )
            reg.fit(X, y)
            self.model = reg
            self.is_fitted = True
        else:
            self.model = None
            self.is_fitted = False

        return self

    def predict_edge_scores(
        self, g: nx.DiGraph, candidate_edges: list[tuple[str, str]], hits_map: dict | None = None
    ) -> dict[tuple[str, str], float]:
        """Возвращает предсказанный скор для каждого кандидата на разрыв."""
        hits_map = hits_map or {}
        if not candidate_edges:
            return {}

        feats = [
            extract_edge_features(g, edge, hits=hits_map.get(edge, 0))
            for edge in candidate_edges
        ]

        if self.is_fitted and self.model is not None:
            X = [_feature_vector(f) for f in feats]
            preds = self.model.predict(X)
            return {
                edge: float(score) for edge, score in zip(candidate_edges, preds)
            }

        return {
            edge: float(_heuristic_score(f))
            for edge, f in zip(candidate_edges, feats)
        }


def find_edges_ml_ranked(
    g: nx.DiGraph,
    target: str = "DOMAIN_ADMINS",
    steps: int = 4,
    sources: list[str] | None = None,
) -> list[dict]:
    """Iteratively interdict edges ranked highest by the supervised surrogate feature scorer."""
    work_graph = g.copy()
    plan = []

    for step in range(1, steps + 1):
        candidate_sources = (
            [n for n in work_graph.nodes() if n != target]
            if sources is None
            else [n for n in sources if n != target and n in work_graph]
        )
        paths = []
        for node in candidate_sources:
            for p in nx.all_simple_paths(work_graph, source=node, target=target):
                if len(p) > 1:
                    paths.append(p)

        if not paths:
            break

        edge_hits = Counter()
        for path in paths:
            for i in range(len(path) - 1):
                edge_hits[(path[i], path[i + 1])] += 1

        candidates = list(edge_hits.keys())
        ranker = EdgeImpactRanker(random_state=42 + step).fit_from_graph(
            work_graph, target=target
        )
        scores = ranker.predict_edge_scores(work_graph, candidates, hits_map=edge_hits)

        best_edge = max(candidates, key=lambda e: scores.get(e, 0.0))
        best_score = round(float(scores.get(best_edge, 0.0)), 3)
        hits = int(edge_hits.get(best_edge, 0))
        rel = work_graph.edges[best_edge].get("relation", "Unknown")
        cost = float(work_graph.edges[best_edge].get("cost", 1.0))

        work_graph.remove_edge(*best_edge)

        rem_paths = 0
        rem_sources = (
            [n for n in work_graph.nodes() if n != target]
            if sources is None
            else [n for n in sources if n != target and n in work_graph]
        )
        for node in rem_sources:
            rem_paths += sum(
                1 for p in nx.all_simple_paths(work_graph, source=node, target=target) if len(p) > 1
            )

        plan.append(
            {
                "step": step,
                "edge": f"{best_edge[0]} -> {best_edge[1]}",
                "relation": rel,
                "cost": cost,
                "paths_broken_now": hits,
                "ml_score": best_score,
                "remaining_paths_after_cut": rem_paths,
            }
        )

    return plan