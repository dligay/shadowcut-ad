# ShadowCut-AD

**Decide which Active Directory links to remove so that the fewest users and computers can still reach Domain Admins, then get reviewable PowerShell to do it.**

ShadowCut-AD takes a BloodHound/SharpHound collection (or a synthetic graph) and chooses which edges to remove under a limit on the number of cuts and on their cost. It counts how many accounts can still reach Tier-0, asks an exact solver for the plan that leaves the fewest, compares it with greedy rules that work on listed attack paths, and generates `remediate.ps1` / `rollback.ps1` that default to `-WhatIf`. The tool never touches a live domain.

![tests](https://github.com/dligay/shadowcut-ad/actions/workflows/tests.yml/badge.svg)

![ShadowCut-AD demo](docs/demo.gif)

## Why

Attack-path tools show *what is exploitable*. Defenders still need to decide *what to fix first* when every fix costs effort and some links cannot be removed. ShadowCut-AD treats this as budgeted edge interdiction: within the limits, leave as few accounts as possible with a way to `DOMAIN_ADMINS`, and report how far simpler rules are from that.

## Closed paths are not protected accounts

An earlier version of the app ranked links by the attack paths they break per unit of cost. On 10 synthetic graphs of about 1,450 nodes with administrator sessions on 25 servers, that plan reported **96% of attack paths removed**, while it cut off only **64%** of the users and servers that could reach Domain Admins. The exact solver, with the same budget, cut off **83%** (proven optimal in all 10).

One account usually has several ways in, so most of its paths can go while the account stays exposed. The app now shows the number of exposed accounts first, and offers the solver's plan whenever it leaves fewer of them than the greedy one.

```bash
python -m experiments.app_vs_reachability
```

The same shows on [BloodHound's sample data](https://bloodhound.specterops.io/get-started/quickstart/ce-ingest-sample-data), where 25 of 92 accounts can reach Tier-0. With four cuts the greedy `hits/cost` rule removes 106 of 260 attack paths (41%) and cuts off 3 of those accounts. The exact solver cuts off 8 with the same number of cuts.

## How far are simple rules from optimal?

![Mean gap to the optimum against the budget](docs/gap_vs_budget.png)

The goal here is to cut off as many users and servers as possible from Domain Admins within a budget, measured against an exact solver on synthetic graphs of 39-152 nodes (30 seeds per size).

- At the tightest budget both path-counting rules, including the greedy `hits/cost` rule, are about a third short of the optimum.
- Dividing by cost does not always help: from half of the full-cut budget upwards, counting paths alone does better.
- A minimum cut with a greedy top-up stays closest, at most 9% short on average. It lives in `experiments/` and is not in the app yet.

Method, scalability and limits: [experiments/RESULTS.md](experiments/RESULTS.md) (in Russian). These are synthetic graphs with randomly assigned edge costs, not real directories.

## Features

- **Graph sources:** SharpHound JSON files and zips, flat `{users, groups, computers}` and `{nodes, edges}` exports, plus a seeded synthetic generator for experiments. In `{nodes, edges}` an edge marked `"protected": true` is never cut, and a node marked `"enabled": false` is not counted as an entry point.
- **Accounts exposed:** how many users and computers can reach the target before and after each step of a plan. Without selected compromised nodes, disabled accounts and accounts already in a privileged group are left out; the latter are listed for review.
- **Fewest exposed accounts:** an exact reachability solver (MILP, no path enumeration) under the same limits. It also works when the path list is cut short.
- **Path-based strategies, all scored on the same path set:**
  - *ShadowCut* greedy, picks edges by `paths severed / remediation cost`.
  - *Baseline Hits* (unweighted) and *Baseline Cheapest*.
  - *Budgeted* greedy with a cumulative cost cap.
  - *Exact MILP* (`scipy.optimize.milp`) that respects protected edges and the budget.
  - *Surrogate ranker*, an experiment: a RandomForest that imitates the greedy choice from structural edge features.
- **Choke points:** ranks the nodes that sit on the most attack paths.
- **Honest limits:** path search is bounded. When it truncates, the UI and CLI say so rather than reporting partial percentages as complete.
- **Remediation output:** `remediate.ps1` and `rollback.ps1` (reverse order, ACL backup hints, `-WhatIf` by default), plus CSV and JSON reports. Graph data reaches PowerShell only through a single escaping function and scripts are saved as UTF-8 with BOM.
- **UI:** dark Streamlit app in English and Russian, with the graph drawn in attack-path layers and the recommended cuts highlighted.

## Quick start

```bash
git clone https://github.com/dligay/shadowcut-ad.git
cd shadowcut-ad
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
streamlit run app.py
```

On Windows, after creating `.venv`, double-click `ShadowCut-AD.cmd`. It starts the server on `127.0.0.1` and opens the browser.

Run the tests (CI runs them on Windows with Python 3.13):

```bash
python -m pytest -q
```

## Benchmark

```bash
python -m src.benchmark --steps 3 --include-exact
```

Runs every path-based strategy on 15 seeded synthetic graphs and reports severed paths, cost, gap to the path optimum and runtime. On the default graphs it says little: the generator routes all Tier-0 paths through one `DC_01 -> DOMAIN_ADMINS` edge, so simply counting paths reaches the optimum. The comparisons that do separate the methods are above and in [experiments/](experiments/RESULTS.md).

### Choke points vs exact MILP under a tight budget

The choke-point heuristic isolates the node that sits on the most open paths, skipping nodes it cannot afford. With the default budget it would simply cut the `DC_01` bottleneck (cost 5), so this comparison fixes the budget below that. Paths are counted from all nodes, up to 3 steps, over the same 15 seeds; none were truncated.

| Nodes (mean) | Gap at budget 3 / 4: choke points (%) | Gap at budget 3 / 4: budgeted greedy (%) | Time at budget 4: greedy / choke / MILP (ms) |
|---:|---:|---:|---:|
| 40 | 3.3 / 0 | 0 / 0 | 0.2 / 0.2 / 7.1 |
| 78 | 10.0 / 3.0 | 3.3 / 0 | 0.3 / 0.4 / 7.4 |
| 153 | 14.2 / 9.6 | 0 / 1.3 | 0.7 / 1.3 / 7.6 |
| 304 | 0 / 5.0 | 0 / 0 | 1.3 / 4.1 / 15.6 |

- Budgeted greedy (`hits/cost`) is as close to the optimum as choke points or closer in every cell, and was faster from 78 nodes up.
- Gap is the mean over seeds and varies between them (standard deviation up to 30 points).
- These budgets cut only a small share of paths (at most about 25%), and the share shrinks as graphs grow.
- MILP is still fast here, so these sizes do not show where it stops being practical.

One cell of the table:

```bash
python -m src.benchmark --include-exact --include-choke --budget 4 --steps 10 --max-steps 3 --num-users 100 --num-groups 20 --num-computers 32 --extra-edges 60
```

Sizes used (users / groups / computers / extra edges): 25/5/8/15, 50/10/16/30, 100/20/32/60, 200/40/64/120.

## Experiments

Budgeted blocking measured by disconnected sources, against an exact MILP that enumerates no paths, with budget sweeps, graph structure and scalability. Results and commands: [experiments/RESULTS.md](experiments/RESULTS.md) (in Russian).

## SharpHound input

Written against the SharpHoundCommon and BloodHound sources. Tested on synthetic fixtures and on BloodHound's official sample data (three domains, format version 6). **It has not been checked against an export of a real directory.**

- **Reads:** users, groups, computers and domains from `{"meta", "data"}` files or zips, in memory.
- **Edges:** group and primary-group membership; sessions; local Administrators, RDP, DCOM and Remote Management groups; delegation (constrained, resource-based, unconstrained); SID history; gMSA/sMSA password reads; ACEs granting control of users, groups, computers or the domain; DCSync (`GetChanges` and `GetChangesAll` on the same principal).
- **Built-in membership:** as BloodHound does, Domain Users and Domain Computers are added to Authenticated Users, and that to Everyone, when a right refers to these groups. These links and the default primary groups are never cut.
- **Target:** `DOMAIN_ADMINS` stands for Domain Admins (RID 512), Domain Controllers (516), Schema Admins (518), Enterprise Admins (519), `BUILTIN` Administrators, Account, Server, Print and Backup Operators, the domain object and writable domain controllers. All domains of an upload share this one target.
- **Administrators:** a user's own membership in one of these groups is never cut. Such accounts are listed, not counted as exposed. A path ends at such an account: its other rights are not searched. A group nested in a privileged group can be cut.
- **Disabled accounts** are not counted as entry points; their links stay, since a disabled account can be enabled again.
- **Skipped:** GPOs, OUs and inheritance, ADCS, trusts, user rights assignments, `SPNTargets`, `WriteGPLink`, and BloodHound's post-processed edges.
- `CanRDP` is derived from Remote Desktop Users membership only, so it can overstate access.
- A link carrying several rights costs as much as its most expensive right, and cutting it removes all of them.
- Generated scripts identify objects by SID. Delegation and `BUILTIN` membership steps stay commented out until you confirm them.

## Limitations

- Path enumeration is exponential in the worst case. Search is bounded by `max_steps` and `max_paths`, so dense enterprise graphs may be truncated. The exposed-account counts and the solver do not depend on it.
- The solver has a 10 s limit. On a synthetic graph of 17,000 nodes with 200 administrator sessions it did not finish; the app says so and keeps the greedy plan.
- The model is a static snapshot with fixed edge costs. It does not model attacker timing or defender detection.
- The surrogate ranker is trained on the current graph's own path hits, not on an offline corpus of optimal solutions.
- Costs are heuristic weights by relation type. Calibrate them for your environment before acting on a plan.

## Project layout

```text
app.py                  Streamlit entry point
src/service.py          analyze(): one entry point for every strategy
src/hardener.py         path enumeration, greedy, budgeted and MILP cutting, reachability solver, choke points
src/sharphound.py       SharpHound files and zips
src/bh_loader.py        BloodHound JSON normalizer
src/generator.py        synthetic AD graphs
src/benchmark.py        multi-seed benchmark and optimality gap
src/ml_ranker.py        RandomForest edge ranker
src/remediation_gen.py  PowerShell remediation/rollback generator
src/ui/, src/i18n.py    interface and en/ru strings
experiments/            budgeted blocking experiments
launcher/               Windows launcher
ai_supply_chain/        separate static scanner for AI model artifacts
test/                   pytest suite
```

Design notes live in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) (in Russian).

## Responsible use

Use ShadowCut-AD only on directories you are authorized to assess. Review every generated script, run it with `-WhatIf` first, and test in a lab before production.

The tool is for hardening and remediation. It does not collect data, exploit anything, evade controls or apply changes by itself, and contributions that add this will not be accepted. To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Side module: AI supply-chain scanner

`ai_supply_chain/` is an independent tool that statically inspects model artifacts (`.pkl`, `.pt`, `.bin`, `.safetensors`, `.onnx`, `config.json`, `requirements.txt`) without executing them. It flags dangerous pickle opcodes, `trust_remote_code`, unpinned or typosquatted dependencies and hash mismatches, and propagates risk along model lineage.

```bash
python -m ai_supply_chain.cli --demo --format markdown
python -m ai_supply_chain.cli --target path/to/model_dir --format json --output audit.json
```
