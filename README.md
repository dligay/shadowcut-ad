# ShadowCut-AD

Graph-based optimization for Active Directory privilege escalation remediation.

## Quickstart
```bash
pip install -r requirements.txt
python src/hardener.py

# ShadowCut-AD

An interactive research workbench for analyzing privilege escalation attack paths in Active Directory graphs and optimizing remediation cost (`hits / cost`), featuring BloodHound JSON ingestion, budget-constrained hardening, cut visualization, multi-seed strategy benchmarking, and ML-based edge ranking.

## Key Features

* **Active Directory Graph Sources:**
  * Reproducible synthetic AD graph generator (`src/generator.py`) with configurable users, groups, computers, extra edges, and `seed`.
  * BloodHound JSON export loader (`src/bh_loader.py`) with configurable target node selection (default: `DOMAIN_ADMINS`).
  * Built-in sample AD graph (`build_sample_ad_graph`) for quick testing and demos.
* **Attack Path Reduction Strategies (`src/hardener.py`):**
  * **ShadowCut (`hits / cost`):** greedy selection prioritizing edges with the highest ratio of severed attack paths to remediation cost.
  * **Baseline Hits:** selects edges purely by path count without factoring in cost.
  * **Baseline Cheapest:** prioritizes lowest-`cost` edges among those on active attack paths.
  * **Budget-Constrained Hardening (`find_best_edges_within_budget`):** selects high-efficiency cuts within a fixed cumulative remediation budget.
* **ML Edge Ranking (`src/ml_ranker.py`):** extracts edge and endpoint structural features (`cost`, `hits`, relation risk weight, node degrees, target proximity bonus) to score and rank candidate edges for removal.
* **Benchmarking, Visualization & Export (`src/benchmark.py`, `src/visualizer.py`, `app.py`):**
  * Multi-seed benchmarking across strategies with average paths removed, average cost, and cost-efficiency (`removed_per_cost`).
  * Graph rendering highlighting recommended edge cuts, `CSV`/`JSON` report exports, and node structural risk metrics (including `betweenness_centrality`) as a foundation for graph ML models.

## Project Structure

```text
shadowcut-ad/
├── app.py                  # Interactive Streamlit application
├── requirements.txt        # Python dependencies
├── README.md               # Project documentation
├── src/
│   ├── bh_loader.py        # BloodHound JSON parser and normalizer
│   ├── generator.py        # Synthetic AD graph generator
│   ├── hardener.py         # Path enumeration, greedy/budgeted hardening, and node features
│   ├── benchmark.py        # Multi-seed strategy evaluation
│   ├── ml_ranker.py        # Edge feature extraction and ML edge ranker
│   └── visualizer.py       # Graph visualization with highlighted cut edges
└── test/
    └── test_hardener.py    # Unit tests (pytest)
```

## Setup & Usage

1. Create and activate a virtual environment, then install dependencies:

```cmd
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

2. Run the test suite:

```cmd
python -m pytest -v
```

3. Launch the Streamlit app:

```cmd
streamlit run app.py
```

## Future Directions

* Scaling beyond full simple-path enumeration via graph heuristics, GNNs, and learning-to-rank models on larger enterprise graphs.
* Modeling multiple compromised entry points (`owned` / `Tier-0` assets) and interdependencies between remediation actions.
* Expanding into adjacent security research areas, including AI model supply chain security.