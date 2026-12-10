![AlertGraph — Hybrid Attack Correlation. Orange alerts converge into a turquoise graph.](docs/assets/alertgraph-banner.svg)

# AlertGraph — Hybrid Attack Correlation

AlertGraph is a cybersecurity research project that links security alerts through observable similarity, causal compatibility, and machine learning to reconstruct explainable attack graphs.

![Python](https://img.shields.io/badge/Python-research-3776AB?logo=python&logoColor=white) ![JavaScript](https://img.shields.io/badge/JavaScript-engine-F7DF1E?logo=javascript&logoColor=black) ![Machine learning](https://img.shields.io/badge/Machine%20Learning-V1%20evaluation-25677D) ![Wazuh](https://img.shields.io/badge/Wazuh-telemetry-1670A6) ![Research project](https://img.shields.io/badge/Status-Research%20Project-146257)

[Try the synthetic demo](#getting-started) · [V1 results](#scientific-results--v1) · [Scientific documentation](#scientific-documentation)

## Overview

A security alert reports a local observation. Incident investigation also needs to establish which observations belong together, in what sequence, and with what evidence. AlertGraph combines similarity in fields such as time, entities, and signatures with compatibility between inferred attack stages. It evaluates manual and learned scores for candidate relationships and reconstructs groups and graphs that can be inspected alongside their source events. Causal compatibility indicates that a transition is plausible. Direct causation requires independent evidence.

## Key features

| Area | Available in the repository |
| --- | --- |
| Alert preparation | Normalization of heterogeneous JSON, JSONL, and CSV alerts. The research pipeline supports reversible meta-alert aggregation and bounded candidate generation. |
| Correlation | Observable similarity, causal compatibility, and manual hybrid scoring. V1 also includes evaluated scikit-learn pair classification and graph reconstruction strategies. |
| Investigation | Local dashboard for predicted groups and inferred stages, with drill-down from meta-alerts to source events in a compatible run. |
| Telemetry and evidence | Wazuh integration and experimental Windows Sysmon evidence tooling. V2 includes versioned schemas, evidence provenance, and strict supervision utilities. |

## Architecture

```mermaid
flowchart TD
    A["Observed security alerts"] --> B["Observable normalization"]
    B --> C["Reversible meta-alert compression"]
    C --> D["Bounded candidate generation"]
    D --> E["Calculated similarity features and causal compatibility"]
    B --> I["Inferred stage categories"]
    I --> E
    E --> F["Manual or ML correlation scoring"]
    F --> P["Predicted relationships"]
    P --> G["Graph reconstruction"]
    G --> H["Local investigation interface"]
    A -. "Source event references" .-> H
    T["Separate ground-truth evidence"] --> V["Supervision and evaluation"]
    D -. "Candidate identities" .-> V
    P -. "Evaluation only" .-> V
    G -. "Evaluation only" .-> V
```

This is the research pipeline. The small JavaScript demo runs the deterministic path directly on the supplied alerts. Ground truth supports supervision and evaluation outside the observable feature path and is unavailable during inference.

## Scientific results — V1

The AIT-ADS study used **2,655,821 original alerts** across **eight scenarios**, represented by **425,777 reversible meta-alerts**. The final search considered **13 ML configurations**. Nested scenario-grouped validation used seven scenarios for development and held one scenario out in each outer fold. Inner validation selected the configuration, threshold, and iteration count. AIT-ADS informed the method development, so these figures are reported as development results. [Experimental protocol](docs/experimental-protocol.md)

### Pair classification

Macro results over the outer scenario folds. The two rows compare documented nested search protocols for the learned approach.

| Nested search | Macro F1 | Balanced accuracy | Average precision | MCC |
| --- | ---: | ---: | ---: | ---: |
| Initial strict search | 71.5% | 82.9% | 69.4% | 0.706 |
| Final strict search (13 configurations) | **73.3%** | **83.9%** | **70.7%** | **0.727** |

### Graph reconstruction

Separate comparison on AIT attack nodes using out-of-fold predictions. The hybrid strategy uses a manual-and-ML core and constrained ML bridges.

| Reconstruction strategy | Incorrect edges | B³ on meta-alerts | ARI on meta-alerts |
| --- | ---: | ---: | ---: |
| Initial ML-only graph | 223,870 | 0.487 | 0.222 |
| Manual core + ML bridges | **55,794** | **0.492** | **0.224** |

The **75.1% relative reduction** applies to incorrect graph edges under this protocol. Improvements in grouping were modest, and the manual-only baseline performed better on the reported SOCBED graph comparison. [Protocol and external comparisons](docs/experimental-protocol.md)

## Project status — V1 vs V2

| Version | Status | Scope |
| --- | --- | --- |
| **V1** | Implemented and experimentally evaluated | Deterministic scoring, learned pair classification, and graph reconstruction with documented development and external analyses. |
| **V2** | Ongoing research and dataset development | Strict supervision, versioned schemas, independently verified labels and evidence provenance, campaign-level separation, and conservative candidate generation. |

**ML V2 is not trained. Training readiness: false.** (`training_ready: false`)

The public V2 snapshot passed **188 synthetic software tests on 18 November 2026**. This is a historical software-validation count, separate from model-performance evaluation. [Public implementation](docs/v2-public-implementation.md) · [Research status](docs/v2-research-status.md)

## Dashboard & demo

The dashboard presents predicted groups, inferred stages, relation counts, and event-level traceability. Node-link graph data is available in the V1 report. The public synthetic report is available through the CLI and a local API endpoint. The dashboard expects a compatible run whose operational data is outside this repository.

The captures below show the existing dashboard in a clean, local copy. Its fixture was derived from the six public demo alerts and the deterministic engine's output. The adapter mapped each alert to one display node and used documentation IP ranges in the displayed event data. The French interface labels are unchanged. The captures illustrate interaction and traceability on synthetic data.

![AlertGraph overview showing two predicted groups and the inferred stages of the selected group](docs/assets/dashboard-synthetic-overview.png)

*Investigation overview. Six synthetic alerts form two predicted groups. The selected group's detail shows its four predicted relationships and its stage drill-down.*

![AlertGraph event dialog showing the selected synthetic alert and its JSON record](docs/assets/dashboard-synthetic-trace.png)

*Event traceability. Opening a source event from a display node reveals its synthetic JSON record.*

## Technology stack

| Area | Stack |
| --- | --- |
| Core engine | JavaScript on Node.js |
| ML and data processing | Python, scikit-learn, NumPy, pandas, PyArrow, joblib |
| Graph analysis | Python igraph, Leidenalg |
| Security telemetry | Wazuh and Windows Sysmon |
| Web interface | HTML, CSS, browser JavaScript, Node.js HTTP |
| Validation | Node.js test runner, Python unittest, JSON Schema, PowerShell evidence tests |

## Getting started

**Public synthetic demo:** Node.js 18 or later suffices. There are no npm runtime dependencies to install.

```sh
npm run demo
npm test
npm start
```

The first command writes `output/demo-report.json`. After the server starts, open [the synthetic report API](http://127.0.0.1:8080/api/report). The [investigation interface](http://127.0.0.1:8080/) uses compatible run documents under `lab/runs/`. In a fresh checkout, the API serves the synthetic example and the dashboard reports an empty run list. The server binds to loopback. If working in a private checkout, use a clean public copy for the demo.

**Advanced research:** Use Python 3.10 or later in a virtual environment. Install the requirements for the part of the project you are working on.

```sh
python -m venv .venv
# Activate the environment for your shell, then install the relevant dependencies.
python -m pip install -r requirements-ml.txt
python -m pip install -r lab/dataset_v2/requirements.txt
python -m unittest lab.dataset_v2.ml_next.test_matched_contrasts
```

Use the [experimental protocol](docs/experimental-protocol.md) for dataset preparation and evaluation. Obtain research datasets from their official sources and follow their terms. PowerShell is needed only for Windows-specific tooling, outside the synthetic demo.

## Repository structure

```text
config/          Defaults and public mappings
data/            Synthetic example
docs/            Scientific protocol, analyses, and presentation assets
lab/dataset_v2/  V2 schemas, provenance, reviewers, and tests
ml/              Dataset preparation, classification, and graph evaluation
public/          Local investigation frontend
src/             Deterministic engine, CLI, and HTTP server
test/            JavaScript tests
```

## Scientific documentation

| Document | Language |
| --- | --- |
| [Experimental protocol and results](docs/experimental-protocol.md) | French |
| [Graph merge and fragmentation diagnostics](docs/graph-fusion-fragmentation-diagnostic.md) | French |
| [V1 label supervision audit](docs/label-supervision-audit-v1.md) | French |
| [V2 supervised dataset design](docs/wazuh-supervised-dataset-v2-design.md) | French |
| [V2 research status](docs/v2-research-status.md) | French |
| [Public V2 implementation](docs/v2-public-implementation.md) | English |

## Limitations

- Candidate coverage bounds which relationships can be recovered. Causal mappings are incomplete and transfer across scenarios varies.
- Incorrect edges can merge separate incidents. Missing edges can fragment one incident even when pair-classification metrics look strong.
- AIT-ADS results reflect development evaluation. They provide no deployment-level guarantee.
- V2 still needs independent campaigns, sufficient strictly supervised positives and difficult negatives, and a reserved final evaluation.

## Security & ethical use

AlertGraph is intended for research, teaching, and authorized cybersecurity environments. The dashboard is a local research tool. Private data, operational evidence, credentials, and sensitive configuration are excluded from publication. Demonstrate the project using the synthetic example.

## Authors & references

AlertGraph is a collaborative academic project. This repository is maintained under [Aym3nGharbi](https://github.com/Aym3nGharbi). See the [repository contributor history](https://github.com/Aym3nGharbi/AlertGraph-Hybrid-Attack-Correlation/graphs/contributors) for public Git attribution.

- [AIT Alert Data Set (AIT-ADS)](https://zenodo.org/records/8263181) and Landauer, Skopik, and Wurzenberger, [Introducing a New Alert Data Set for Multi-Step Attack Analysis](https://doi.org/10.1145/3675741.3675748).
- [SOCBED](https://github.com/fkie-cad/socbed) and [Reproducible and Adaptable Log Data Generation for Sound Cybersecurity Experiments](https://arxiv.org/abs/2111.07847).
- [DARPA 2000 scenario-specific datasets, MIT Lincoln Laboratory](https://www.ll.mit.edu/r-d/datasets/2000-darpa-intrusion-detection-scenario-specific-datasets).

## License

The repository currently has no license file. Check the applicable rights with the authors before reuse or redistribution. Third-party resources have their own terms.
