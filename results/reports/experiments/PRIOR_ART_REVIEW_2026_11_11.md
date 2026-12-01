# Bounded primary-source review, 2026-11-11

This is a targeted methods review, not a systematic review or proof of novelty.
Search scope: package malware, active learning, label budgets, campaign adaptation,
and malware concept drift. Included primary research records with directly relevant
methods; excluded aggregators, Reddit, product marketing, unrelated papers sharing
the MalGuard name, and unverified handover citations. No published metric is used
as a comparable baseline for the present corpus.

Queries used:

- `PyPI malicious package active learning campaign label efficient detection`
- `"malicious packages" "active learning"`
- `"malicious package" "active learning" PyPI npm campaign`
- `"malicious packages" "label budget"`
- `"Label-efficient Training Updates" malware`
- `"Continuous Learning for Android Malware Detection" security23 paper`
- `site.usenix.org "MalGuard" dataset benign`

| Primary source and inspected location | Verified method relevance | Consequence here |
|---|---|---|
| [Chen, Ding, Wagner, 2023](https://people.eecs.berkeley.edu/~daw/papers/cont-use23.pdf), abstract, introduction and methods discussion; [author code](https://github.com/wagner-group/active-learning) | Android continuous learning uses active queries, contrastive representations and a pseudo-loss selector. | Active malware adaptation is established; this pilot does not reproduce that method or claim its novelty. |
| [Minnei et al., arXiv:2603.28396v1](https://arxiv.org/html/2603.28396v1), II-B, IV-A/B and related work | Compares label-efficient updates on Android/Windows with shared models and label budgets; includes entropy, CoreSet, CLUE and BADGE. Discusses probability calibration for its SVM. | Equal budgets and random/full-label references are necessary controls. Our entropy uses explicitly uncalibrated logistic outputs, and is a simpler pilot. |
| [Gao et al., MalGuard, arXiv:2506.14466v1](https://arxiv.org/html/2506.14466v1), 2.3, 4 and 5.1 | Graph-centrality API feature construction for PyPI; section 5.1 describes an 80/20 random train/test partition. | Package detection is established; its random split cannot serve as an unseen-group adaptation result. |
| [Montaruli et al., arXiv:2512.04338v1](https://arxiv.org/html/2512.04338v1), II-B and III | Evaluates code transformations and adversarial training for package detection. | Adversarial adaptation differs from annotation-budget adaptation; future robustness evaluation should be explicit. |
| [Guo et al., PyGuard, arXiv:2601.16463v1](https://arxiv.org/html/2601.16463v1), 3, 4 and 6 | Behavioral pattern mining and knowledge-assisted package detection; reports separate evaluation datasets. | Pattern mining is not itself an oracle-query experiment. Cue counts in our source audit do not establish malicious intent. |

Potential leads not adopted: `Metadata Compressibility and Evaluation Bias in
Malicious Package Detection for NPM and PyPI` (publisher search result), and the
previous Nature lead. Neither was sufficiently reviewed for a methods claim here.
Backward/forward citation coverage and a registered search protocol remain needed
before a publication claims an unfilled package-specific gap. The present paper
draft reports an implementation and limited pilot, with **no novelty claim**.

Metadata references: [PyPI release JSON API](https://docs.pypi.org/api/json/),
[OSV batch queries and pagination](https://google.github.io/osv.dev/post-v1-querybatch/).
Artifact hashes verify identity, not package safety. Current advisory absence does
not prove a clean label or reconstruct past label availability.
