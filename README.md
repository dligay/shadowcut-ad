# ShadowCut-AD

An interactive research workbench for **budgeted attack-path interdiction** on directed Active Directory (AD) privilege graphs (BloodHound-compatible schemas). ShadowCut-AD models privilege-escalation remediation as a cost-weighted edge-interdiction problem (`hits / cost`), combining BloodHound JSON ingestion, multi-source `owned` entry-point scoping, budget-constrained greedy interdiction, exact MILP optimization (`scipy.optimize.milp`), supervised surrogate edge ranking, reviewable PowerShell remediation generation, and reproducible multi-seed benchmarking.

In the AD attack-graph hardening literature (shortest-path / minimum-cut blocking and Stackelberg interdiction on BloodHound graphs), defenders seek a minimum-cost set of edge removals that severs paths from compromised principals to Tier-0 assets (`DOMAIN_ADMINS`). ShadowCut-AD implements fast greedy and surrogate-ranked approximations alongside an exact MILP baseline and a separate static AI model supply-chain security track (`ai_supply_chain/`).

## Key Features

- **Active Directory Graph Sources (`src/generator.py`, `src/bh_loader.py`):**
  - Reproducible synthetic AD graph generator with configurable users, groups, computers, extra edges, deterministic `num_owned` entry-node sampling, and `seed`.
  - BloodHound export loader for SharpHound / BloodHound CE files and zips (see below), flat `{users, groups, computers}` dictionaries, and universal `{nodes, edges}` schemas, parsing `owned` / `Properties.owned` flags and normalizing target nodes (default: `DOMAIN_ADMINS`).
  - Built-in sample AD graph (`build_sample_ad_graph`) for quick testing and demos.
- **Budgeted Attack-Path Interdiction & Exact MILP (`src/hardener.py`):**
  - **ShadowCut (`hits / cost`):** greedy interdiction prioritizing edges with the highest ratio of severed simple attack paths to remediation cost.
  - **Baseline Hits (unweighted):** greedy edge selection by path hit count without cost weighting.
  - **Baseline Cheapest:** selects minimum-cost edges participating in active attack paths.
  - **Budget-Constrained Interdiction (`find_best_edges_within_budget`):** enforces a cumulative remediation cost cap across `owned` or all-node scopes.
  - **Exact MILP Solver (`find_optimal_milp_cuts`):** solves budgeted path-interdiction via `scipy.optimize.milp` over simple paths up to `max_steps` while respecting protected/immutable edges and budget constraints.
- **Feature-Based Edge Risk Scoring / Surrogate Ranking (`src/ml_ranker.py`):** extracts tabular structural and relation features (`cost`, `hits`, relation risk weight, endpoint in/out degrees, target proximity bonus) and trains a `RandomForestRegressor` surrogate model (with a deterministic heuristic fallback when `scikit-learn` is unavailable) to rank candidate edges for interdiction.
- **Safe PowerShell Remediation & Visualization (`src/remediation_gen.py`, `src/visualizer.py`, `app.py`):**
  - Generates dry-run (`-WhatIf`) `remediate.ps1` and reverse-ordered `rollback.ps1` scripts with ACL backup hints (`Export-Clixml`), without executing live AD mutations.
  - Dark-mode graph rendering highlighting recommended edge cuts and `owned` entry nodes, plus `CSV`/`JSON` report exports.

## SharpHound Input

Written against the SharpHoundCommon and BloodHound source code and tested only on synthetic fixtures: **it has not been tested on a real export yet**.

- **Files:** several `{"meta", "data"}` JSON files and/or SharpHound zips, read in memory. Used object types: users, groups, computers, domains.
- **Edges:** group and primary group membership; sessions; local Administrators, Remote Desktop Users, Distributed COM Users and Remote Management Users; constrained and resource-based delegation, unconstrained delegation; SID history; gMSA/sMSA password dumping; ACEs that give control of a user, group, computer or domain; DCSync (`GetChanges` and `GetChangesAll` held by the same principal).
- **Target:** `DOMAIN_ADMINS` stands for Domain Admins (RID 512), Enterprise Admins (519), `BUILTIN\Administrators`, the domain object and writable domain controllers.
- **Skipped:** GPOs, OUs, containers and their inheritance, `GPOChanges`, certificate services (ADCS), trusts, user rights assignments, `SPNTargets`, `WriteGPLink`, `GetChangesInFilteredSet`, and BloodHound's post-processed edges (implicit `Everyone` / `Authenticated Users` membership, DCSync combined from two different groups, owner-rights analysis).
- `CanRDP` comes from Remote Desktop Users membership alone, without checking the logon right, so it can overstate access.
- A link that carries several rights costs as much as the most expensive one, and cutting it means removing all of them.
- Scripts identify AD objects by SID and run against the current domain. For `BUILTIN` groups they name the domain from the upload with `-Server`; those membership commands stay commented until you confirm the domain is yours.
- Delegation steps (commented) remove only the target's SPNs, after saving the current list.

## Project Structure

```text
shadowcut-ad/
├── app.py                  # Interactive Streamlit application
├── .streamlit/config.toml  # Dark theme and loopback-only server
├── requirements.txt        # Python dependencies
├── README.md               # Project documentation
├── src/
│   ├── bh_loader.py        # BloodHound JSON parser and normalizer
│   ├── sharphound.py       # SharpHound files and zips
│   ├── generator.py        # Synthetic AD graph generator
│   ├── hardener.py         # Path enumeration, greedy/budgeted/MILP hardening, and node features
│   ├── benchmark.py        # Multi-seed strategy evaluation & optimality gap
│   ├── ml_ranker.py        # Tabular feature extraction and RandomForest surrogate ranker
│   ├── remediation_gen.py  # Safe (-WhatIf) PowerShell remediation & rollback generator
│   ├── service.py          # analyze(): one entry point for every strategy
│   ├── i18n.py             # English and Russian interface strings
│   ├── ui/                 # Sidebar, tabs, and styles
│   └── visualizer.py       # Layered attack-path drawing with highlighted cuts & owned nodes
├── ai_supply_chain/        # AI model supply-chain security module
│   ├── scanner.py          # Static model & manifest inspector (pickle, safetensors, onnx, deps)
│   ├── graph_risk.py       # Model dependency & fine-tuning lineage risk propagation
│   └── cli.py              # CLI audit report exporter (Markdown / JSON)
└── test/
    ├── test_hardener.py         # Active Directory hardener
    ├── test_service.py          # analyze() and exported plans
    ├── test_remediation.py      # PowerShell script generation and injection safety
    ├── test_ui.py               # Streamlit app in both languages
    ├── test_launcher.py         # Windows launcher server
    └── test_ai_supply_chain.py  # AI supply-chain security
```

## Setup & Usage

### Linux (Ubuntu / Debian)

1. Install Python 3 and virtual environment tools if needed, then create and activate `.venv`:

```bash
sudo apt update && sudo apt install -y python3 python3-venv python3-pip
git clone https://github.com/dligay/shadowcut-ad.git
cd shadowcut-ad
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
```

2. Run tests and start the Streamlit app:

```bash
python -m pytest -v
streamlit run app.py
```

### macOS

1. Ensure Python 3 is installed (via Homebrew or official installer), then create and activate `.venv`:

```bash
# Optional: brew install python
git clone https://github.com/dligay/shadowcut-ad.git
cd shadowcut-ad
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
```

2. Run tests and start the Streamlit app:

```bash
python -m pytest -v
streamlit run app.py
```

### Windows: one-click launcher

Once `.venv` is set up (see below), double-click `ShadowCut-AD.cmd`. It starts the server in the background on `127.0.0.1` (port 8501, or the next free one) and opens the browser. Use the launcher window to restart or stop; closing it stops the server. Server output goes to `.run/streamlit.log`.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for how the launcher, UI, and analysis layers fit together.

### Windows (CMD / PowerShell)

1. Create and activate `.venv`, then install dependencies:

```cmd
git clone https://github.com/dligay/shadowcut-ad.git
cd shadowcut-ad
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

In PowerShell, activate the environment with `.venv\Scripts\Activate.ps1` (or invoke `.venv\Scripts\python.exe` and `.venv\Scripts\streamlit.exe` directly if script execution is restricted).

2. Run tests and start the Streamlit app:

```cmd
python -m pytest -v
streamlit run app.py
```

## Experimental Evaluation & Benchmarks

All interdiction strategies can be evaluated deterministically across multiple seeds via:

```bash
python -m src.benchmark
python -m src.benchmark --owned-only
python -m src.benchmark --steps 3 --include-exact
```

**Evaluation Configuration:** 15 deterministic seeds (`42, 7, 13, 21, 99, 101, 202, 303, 404, 505, 606, 707, 808, 909, 1010`), `steps=4`, `num_users=25`, `num_groups=5`, `num_computers=8`, `extra_edges=15`, `num_owned=2`, target `DOMAIN_ADMINS` (mean graph size: `39.7` nodes, `50.3` edges).

**All-Nodes Scope (`owned_only=False`, `65.3 ± 36.6` initial paths):**

| Strategy | Reduction (%) | Remaining Paths | Total Cost | Efficiency (paths/cost) | Runtime (ms) |
|---|---:|---:|---:|---:|---:|
| ShadowCut (`hits/cost`) | 100.0 ± 0.0 | 0.0 ± 0.0 | 6.04 ± 2.02 | 11.642 ± 7.148 | 3.08 ± 1.04 |
| Baseline Hits (unweighted) | 100.0 ± 0.0 | 0.0 ± 0.0 | 5.0 ± 0.0 | 13.067 ± 7.317 | 2.62 ± 0.75 |
| Baseline Cheapest (min cost) | 15.9 ± 11.2 | 56.6 ± 33.7 | 4.44 ± 0.22 | 1.969 ± 1.048 | 7.21 ± 2.34 |
| Surrogate Ranker (RandomForest) | 100.0 ± 0.0 | 0.0 ± 0.0 | 5.66 ± 0.99 | 11.916 ± 6.943 | 37.63 ± 13.25 |

**Owned-Only Scope (`owned_only=True`, `2.8 ± 2.1` initial paths from 2 owned nodes):**

| Strategy | Reduction (%) | Remaining Paths | Total Cost | Efficiency (paths/cost) | Runtime (ms) |
|---|---:|---:|---:|---:|---:|
| ShadowCut (`hits/cost`) | 100.0 ± 0.0 | 0.0 ± 0.0 | 4.09 ± 1.97 | 0.759 ± 0.476 | 0.24 ± 0.08 |
| Baseline Hits (unweighted) | 100.0 ± 0.0 | 0.0 ± 0.0 | 3.95 ± 1.65 | 0.771 ± 0.495 | 0.22 ± 0.08 |
| Baseline Cheapest (min cost) | 100.0 ± 0.0 | 0.0 ± 0.0 | 4.45 ± 2.37 | 0.714 ± 0.445 | 0.23 ± 0.13 |
| Surrogate Ranker (RandomForest) | 100.0 ± 0.0 | 0.0 ± 0.0 | 5.06 ± 0.65 | 0.537 ± 0.317 | 27.48 ± 8.85 |

### Exact MILP Interdiction & Optimality Gap

When `include_exact=True` is enabled, strategies are evaluated over the same bounded simple-path set up to `max_steps` against an exact MILP solution (`find_optimal_milp_cuts` via `scipy.optimize.milp`) under a reference remediation budget, reporting `optimality_gap_pct`:

$$\text{Gap (\%)} = \max\left(0, \frac{\text{Cut}_{\text{MILP}} - \text{Cut}_{\text{strategy}}}{\text{Cut}_{\text{MILP}}}\right) \times 100$$

**Multi-Seed Benchmark with Exact MILP (`steps=3`, `seeds=15`, `59.2 ± 26.4` initial paths):**

| Strategy | Reduction (%) | Remaining Paths | Total Cost | Efficiency (paths/cost) | Gap (%) | Runtime (ms) |
|---|---:|---:|---:|---:|---:|---:|
| ShadowCut (`hits/cost`) | 99.4 ± 2.2 | 0.3 ± 1.3 | 5.71 ± 1.06 | 10.762 ± 5.447 | 0.56 ± 2.15 | 2.95 ± 0.95 |
| Baseline Hits (unweighted) | 100.0 ± 0.0 | 0.0 ± 0.0 | 5.0 ± 0.0 | 11.84 ± 5.281 | 0.0 ± 0.0 | 2.59 ± 0.76 |
| Baseline Cheapest (min cost) | 10.8 ± 5.0 | 53.3 ± 25.3 | 3.27 ± 0.14 | 1.79 ± 0.827 | 89.16 ± 4.96 | 5.34 ± 1.78 |
| Surrogate Ranker (RandomForest) | 100.0 ± 0.0 | 0.0 ± 0.0 | 5.66 ± 0.99 | 10.866 ± 5.392 | 0.0 ± 0.0 | 33.26 ± 11.78 |
| Exact MILP (Optimum) | 100.0 ± 0.0 | 0.0 ± 0.0 | 5.0 ± 0.0 | 11.84 ± 5.281 | 0.0 ± 0.0 | 7.18 ± 1.44 |

## Limitations & Threat Model Scope

- **Synthetic Topology Artifact:** The synthetic generator routes all Tier-0 paths through a single `DC_01 -> DOMAIN_ADMINS` (`cost=5.0`) bottleneck. Consequently, `Baseline Hits` immediately cuts that single choke point at cost `5.0`, whereas `ShadowCut (hits/cost)` occasionally selects multiple lower-cost upstream `MemberOf` edges first when their `hits/cost` ratio exceeds `total_paths / 5.0`. Real enterprise BloodHound graphs typically exhibit multi-DC and cross-domain redundancy without a single universal cut edge.
- **Greedy Heuristic vs. Exact Optimum:** Greedy `hits/cost` and `RandomForest` surrogate ranking are polynomial-time heuristics over enumerated paths; they do not guarantee the global optimum achievable by exact Mixed-Integer Linear Programming (MILP) formulations of minimum-cost edge interdiction.
- **Static Snapshot & Path Enumeration:** Analysis assumes a static BloodHound/AD snapshot with fixed edge costs and no dynamic lateral-movement timing. Exhaustive simple-path enumeration is tractable on small-to-medium subgraphs (e.g., `~40` nodes or `owned`-scoped subgraphs) but requires bounded path length (`max_steps` / `max_paths`) or flow/MILP formulations on dense enterprise graphs.
- **Surrogate Ranker Supervision:** `EdgeImpactRanker` fits a `RandomForestRegressor` on structural features derived from the current graph's path hits (`heuristic_ratio + 0.1 * rel_weight`) rather than an offline dataset of ground-truth MILP solutions; it is a fast tabular surrogate rather than a deep GNN.

## AI Model Supply Chain Security (`ai_supply_chain/`)

A self-contained second research track focused on static AI model artifact inspection and upstream-to-downstream lineage risk propagation:

- **Static Artifact & Manifest Scanner (`ai_supply_chain/scanner.py`):**
  - Inspects `.pkl`, `.pt`, `.bin`, `.safetensors`, `.onnx`, `config.json`, and `requirements.txt` without executing untrusted payloads.
  - Detects unsafe `pickle` opcodes (`GLOBAL`, `STACK_GLOBAL`, `REDUCE`, `INST`, `OBJ`) referencing dangerous modules (`os`, `subprocess`, `builtins`, etc.), Hugging Face `auto_map`/`trust_remote_code` flags, unpinned/typosquatted dependencies, and missing or mismatched SHA-256 provenance hashes, producing a 0–100 risk score and explainable findings.
- **Lineage Risk Propagation (`ai_supply_chain/graph_risk.py`):**
  - Models `dependency / base_model -> fine-tuned adapter -> deployed endpoint` graphs in NetworkX and propagates supply-chain compromise risk downstream with origin tracing.
- **CLI & Tests:**

```bash
# Run the synthetic demo audit (Markdown or JSON)
python -m ai_supply_chain.cli --demo --format markdown
python -m ai_supply_chain.cli --target path/to/model_dir --format json --output audit.json

# Run all tests (AD hardener + AI supply chain)
python -m pytest -v
```

## Future Directions

- Scaling beyond full simple-path enumeration via graph heuristics, GNNs, and learning-to-rank models on larger enterprise graphs.
- Modeling multiple compromised entry points (`owned` / `Tier-0` assets) and interdependencies between remediation actions.
- Expanding into adjacent security research areas, including AI model supply chain security.
