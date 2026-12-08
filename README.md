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
├── ai_supply_chain/        # AI model supply-chain security module
│   ├── scanner.py          # Static model & manifest inspector (pickle, safetensors, onnx, deps)
│   ├── graph_risk.py       # Model dependency & fine-tuning lineage risk propagation
│   └── cli.py              # CLI audit report exporter (Markdown / JSON)
└── test/
    ├── test_hardener.py    # Active Directory hardener tests (pytest)
    └── test_ai_supply_chain.py  # AI supply-chain security tests (pytest)
```

## Setup & Usage

### Linux (Ubuntu / Debian)

1. Install Python 3 and virtual environment tools if needed, then create and activate `.venv`:

```bash
sudo apt update && sudo apt install -y python3 python3-venv python3-pip
git clone [https://github.com/dligay/shadowcut-ad.git](https://github.com/dligay/shadowcut-ad.git)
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
git clone [https://github.com/dligay/shadowcut-ad.git](https://github.com/dligay/shadowcut-ad.git)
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

### Windows (CMD / PowerShell)

1. Create and activate `.venv`, then install dependencies:

```cmd
git clone [https://github.com/dligay/shadowcut-ad.git](https://github.com/dligay/shadowcut-ad.git)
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

## AI Model Supply Chain Security (`ai_supply_chain/`)

A self-contained second research track focused on static AI model artifact inspection and upstream-to-downstream lineage risk propagation:

* **Static Artifact & Manifest Scanner (`ai_supply_chain/scanner.py`):**
  * Inspects `.pkl`, `.pt`, `.bin`, `.safetensors`, `.onnx`, `config.json`, and `requirements.txt` without executing untrusted payloads.
  * Detects unsafe `pickle` opcodes (`GLOBAL`, `STACK_GLOBAL`, `REDUCE`, `INST`, `OBJ`) referencing dangerous modules (`os`, `subprocess`, `builtins`, etc.), Hugging Face `auto_map`/`trust_remote_code` flags, unpinned/typosquatted dependencies, and missing or mismatched SHA-256 provenance hashes, producing a 0–100 risk score and explainable findings.
* **Lineage Risk Propagation (`ai_supply_chain/graph_risk.py`):**
  * Models `dependency / base_model -> fine-tuned adapter -> deployed endpoint` graphs in NetworkX and propagates supply-chain compromise risk downstream with origin tracing.
* **CLI & Tests:**

```bash
# Run the synthetic demo audit (Markdown or JSON)
python -m ai_supply_chain.cli --demo --format markdown
python -m ai_supply_chain.cli --target path/to/model_dir --format json --output audit.json

# Run all tests (AD hardener + AI supply chain)
python -m pytest -v
```

## Future Directions

* Scaling beyond full simple-path enumeration via graph heuristics, GNNs, and learning-to-rank models on larger enterprise graphs.
* Modeling multiple compromised entry points (`owned` / `Tier-0` assets) and interdependencies between remediation actions.
* Expanding into adjacent security research areas, including AI model supply chain security.