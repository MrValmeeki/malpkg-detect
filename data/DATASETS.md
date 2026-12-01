# Datasets used in MalPkg

Every source below is recorded in the repository's acquisition manifests
(`reports/extension_v1/`, `extract/*.py`). Counts are taken from those files.

> **Warning:** the malicious datasets contain real, live malware. Download them only for
> research, and never install, unpack to disk or run them.

## 1. Malicious packages (positives)

### DataDog Malicious Software Packages Dataset
- **What it is:** an open collection of malicious PyPI and npm packages that DataDog's
  security team found in the wild. Each package is stored as an archive in a password-protected zip.
- **Link:** https://github.com/DataDog/malicious-software-packages-dataset
- **Exact version we used (frozen commit):**
  https://github.com/DataDog/malicious-software-packages-dataset/tree/6bb9b6307576c3a987f26ed301358dbab8216589
- **Used for:**
  - **PyPI:** 2,530 malicious archives, made up of 2,502 `malicious_intent` and 28 `compromised_lib`.
    - Archives by the year they were added: 2023 1,397; 2024 523; 2025 366; 2026 244.
  - **npm:** 220 malicious archives acquired, made up of 173 `malicious_intent` and 47 `compromised_lib`.
    - 153 of them were eligible after preprocessing.
- **Package lists (manifests):**
  - `samples/pypi/manifest.json` and `samples/npm/manifest.json` at the commit above.
  - Saved copies: `reports/extension_v1/acquisition/*_malicious_manifest.json`.

## 2. Campaign labels

### Bad Packages catalogue (kam193 / Kamil Mańkowski)
- **What it is:** a public catalogue that groups malicious packages into named attack campaigns.
- **Website:** https://bad-packages.kam193.eu/
- **Campaign data (GitHub):** https://github.com/kam193/package-campaigns
- **Exact version we used (frozen commit):**
  https://github.com/kam193/package-campaigns/tree/f025ac124cc85f80b3a10f9fd32bd51216994ca6
- **Used for:**
  - It gave 402 name matches against DataDog packages, spread across 59 campaigns.
  - 378 of those matches are exact on the affected version.
  - Seven PyPI campaigns were large enough to experiment on.
- **Caveat:** these campaign labels are the catalogue author's own reports, not independent
  expert labels. npm has no campaign labels.

## 3. Clean packages (controls, "presumed negatives")

### a) Current popular PyPI packages: Top PyPI Packages (Hugo van Kemenade)
- **What it is:** a monthly list of the 15,000 most-downloaded PyPI projects, built from
  PyPI's public download statistics.
- **Website:** https://hugovk.github.io/top-pypi-packages/
- **Data file used:** https://hugovk.github.io/top-pypi-packages/top-pypi-packages.min.json
  - The snapshot was last updated 2026-11-01. It is saved at `reports/extension_v1/acquisition/pypi_population.json`.
- **Used for:** 1,200 names drawn at random with seed 20261111, giving 605 archives acquired.
  - The same list also supplied the popular half of the original 134-package pilot control set.

### b) Historical PyPI controls: Chainguard "Taming Bad Python Packages" benchmark
- **What it is:** a list of randomly chosen ordinary PyPI packages, published in August 2023
  as part of a malware-detector benchmark.
- **Blog post:** https://www.chainguard.dev/unchained/taming-bad-python-packages-assessing-python-malware-detectors-with-a-benchmark-dataset
- **Data repository:** https://github.com/lyvd/taming-bad-python-packages-blog-post
  - The frozen commit is `f01e5116537dc44277bcc5f1283125c030f6c1ab`.
- **Used for:** 343 historical control archives acquired.
- **Caveat:** the list gives package names and versions but no file hashes, so we cannot prove the bytes
  we downloaded today are identical to those of 2023.

### c) npm controls: npm registry search API
- **What it is:** npm's official search endpoint.
- **Example query:** https://registry.npmjs.org/-/v1/search?text=react&size=250&quality=0&popularity=1&maintenance=0
- **Search terms used:** react, cli, util, server, test, library, data, node.
- **Used for:** 800 names drawn at random with seed 20261111, giving 407 archives acquired.

**Eligible after preprocessing:**

| Control set | Eligible |
|---|---|
| PyPI controls | 565 (278 of them historical) |
| npm controls | 225 |

## 4. Services used to download and check packages

| Service | Link | Purpose |
|---|---|---|
| PyPI JSON API | https://docs.pypi.org/api/json/ | Version, upload date and SHA-256 of each PyPI file |
| PyPI file host | https://files.pythonhosted.org/ | Download of PyPI archives |
| npm registry | https://registry.npmjs.org/ (docs: https://docs.npmjs.com/cli/v11/using-npm/registry/) | npm metadata, tarballs and integrity hashes |
| OSV database | https://osv.dev/ (batch API: https://google.github.io/osv.dev/post-v1-querybatch/) | Check that no control is a known malicious or vulnerable package |

## 5. Summary table

| Dataset | Role | Ecosystem | Acquired | Eligible / used |
|---|---|---|---|---|
| DataDog dataset | malicious | PyPI | 2,530 | 2,530 |
| DataDog dataset | malicious | npm | 220 | 153 |
| Bad Packages (kam193) | campaign labels | PyPI | 402 matches / 59 campaigns | 7 campaigns |
| Top PyPI Packages | clean controls (current) | PyPI | 605 | 565 PyPI controls in total, together with the Chainguard set |
| Chainguard benchmark | clean controls (historical) | PyPI | 343 | 278 of the 565 |
| npm registry search | clean controls | npm | 407 | 225 |

Clean controls are **presumed** clean, because they passed registry and OSV checks. They are not proven clean.
