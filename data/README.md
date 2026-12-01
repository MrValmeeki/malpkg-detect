# Data

The full datasets are not stored here. The malicious packages are live malware, and the archives total several GB.
`DATASETS.md` gives the name, link, exact frozen version and counts for every source:

| Dataset | Link |
|---|---|
| DataDog Malicious Software Packages Dataset (malicious PyPI and npm) | https://github.com/DataDog/malicious-software-packages-dataset |
| Bad Packages campaign catalogue (campaign labels) | https://bad-packages.kam193.eu/ |
| Top PyPI Packages (clean PyPI controls) | https://hugovk.github.io/top-pypi-packages/ |
| Chainguard benchmark list (historical clean PyPI controls) | https://github.com/lyvd/taming-bad-python-packages-blog-post |
| npm registry search (clean npm controls) | https://registry.npmjs.org/-/v1/search |

Small samples included here:

| File | Contents |
|---|---|
| `pypi_inventory.csv` | One row per malicious PyPI archive from the DataDog dataset (category, name, version, date, size) |
| `benign_inventory.csv` | The 134 presumed-clean PyPI packages of the pilot study |
| `clusters.csv` | Near-duplicate group assignments |
| `readability.csv` | Static-reader coverage per archive |
