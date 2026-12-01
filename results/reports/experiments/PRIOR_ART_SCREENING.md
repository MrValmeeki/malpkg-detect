# Initial prior-art screening

Search date: 2026-11-05. This is a reproducible starting screen, not a systematic
review or proof of an unfilled gap. No paper performance numbers are adopted as
baselines. Primary publication/author abstract pages were inspected; full methods,
supplements, and implementations have not yet been reviewed.

Queries used:

- `site.usenix.org malware "active learning" distribution shift`
- `site.arxiv.org malicious packages active learning PyPI campaign temporal`
- `site.arxiv.org "label-efficient" malware 2026`

| Verified primary record | What the inspected abstract establishes | Implication / full-text question |
|---|---|---|
| [Chen, Ding, Wagner, Continuous Learning for Android Malware Detection, USENIX Security 2023](https://www.usenix.org/conference/usenixsecurity23/presentation/chen-yizheng) | Active learning combined with contrastive learning to address malware concept drift. | Active learning for malware adaptation is established. Examine query baselines, temporal protocol, and family isolation. |
| [Minnei et al., Label-efficient Training Updates for Malware Detection over Time, arXiv:2603.28396v1, 2026-03-30](https://arxiv.org/abs/2603.28396v1) | Model-agnostic comparison of AL and SSL updates for Android and Windows malware under distribution drift. Listed as submitted to IEEE TIFS, not verified as accepted. | Confirms the March 2026 lead in the handover. Compare its budget and drift methodology before proposing a narrower package-domain contribution. |
| [Gao et al., MalGuard: Towards Real-Time, Accurate, and Actionable Detection of Malicious Packages in PyPI Ecosystem, USENIX Security 2025](https://www.usenix.org/conference/usenixsecurity25/presentation/gao-xingan) | PyPI malicious-package detection with graph-based API feature construction and traditional ML. | PyPI detection is established. Inspect collection, negative labels, split independence, and deploy-time evaluation. |
| [Montaruli et al., One Detector Fits All: Robust and Adaptive Detection of Malicious Packages from PyPI to Enterprises, arXiv:2512.04338v1](https://arxiv.org/abs/2512.04338v1) | Studies robustness to code transformations and different FPR requirements; record identifies ACSAC 2025 proceedings. | “Adaptive” is not automatically label-budget adaptation. Read full methods before distinguishing contributions. |

A publisher search result for “Version context and control construction in machine
learning detection of malicious package updates across npm and PyPI” surfaced at
`https://www.nature.com/articles/s41598-026-71750-5`; opening it failed behind a
publisher redirect. Treat it as an **unverified lead**, not evidence for claims.
Other handover names remain unverified. No exact package-specific campaign-held-out
AL gap can be inferred from this short screen.

Next review: search ACM, IEEE, USENIX, arXiv, and backward/forward citations with
explicit synonym combinations for package malware, supply-chain malware, active
learning, analyst feedback, label budgets, concept drift, and campaign/family
holdout. Record date ranges, inclusion criteria, rejected leads, versions, and
full-text evidence locations. Build a matrix of ecosystem, label unit, query
strategy, temporal availability, campaign/group isolation, negative construction,
and annotation budget. Only then write contribution/novelty statements.
