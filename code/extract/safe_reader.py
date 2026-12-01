import zipfile
from pathlib import Path
import pandas as pd
from tqdm import tqdm

PWD = b"infected"
TEXT_EXT = {".py", ".txt", ".cfg", ".toml", ".json", ".md", ".rst", ".ini", ".yml", ".yaml", ".sh", ".js"}
TEXT_NAMES = {"PKG-INFO", "METADATA", "setup.py", "setup.cfg", "pyproject.toml"}
MAX_FILE = 300_000     # bytes per file
MAX_TOTAL = 3_000_000  # bytes per package
MAX_ZIP = 5_000_000    # skip archives bigger than 5 MB

def read_package(zip_path):
    """Read text files from an encrypted zip into memory. Nothing is extracted or run."""
    files, total = {}, 0
    with zipfile.ZipFile(zip_path) as zf:
        zf.setpassword(PWD)
        for info in zf.infolist():
            if info.is_dir():
                continue
            name = info.filename
            base = name.rsplit("/", 1)[-1]
            if base not in TEXT_NAMES and Path(base).suffix.lower() not in TEXT_EXT:
                continue
            if info.file_size > MAX_FILE or total + info.file_size > MAX_TOTAL:
                continue
            with zf.open(info) as fh:
                data = fh.read(MAX_FILE + 1)
            if len(data) > MAX_FILE:
                continue
            total += len(data)
            files[name] = data.decode("utf-8", errors="replace")
    return files

if __name__ == "__main__":
    inv = pd.read_csv(Path.home() / "malpkg-detect/data/pypi_inventory.csv")
    rows = []
    for p in tqdm(inv.path):
        r = {"path": p}
        if Path(p).stat().st_size > MAX_ZIP:
            r["status"] = "skipped_large"
        else:
            try:
                f = read_package(p)
                r.update(status="ok", n_files=len(f),
                         has_setup=any(n.endswith("setup.py") for n in f),
                         n_chars=sum(len(v) for v in f.values()))
            except Exception as e:
                r["status"] = "error:" + type(e).__name__ + ":" + str(e)[:60]
        rows.append(r)
    res = pd.DataFrame(rows)
    res.to_csv(Path.home() / "malpkg-detect/data/readability.csv", index=False)
    print(res.status.value_counts())
    ok = res[res.status == "ok"]
    print("\nHas setup.py:", int(ok.has_setup.sum()), "of", len(ok))
    print("Zero readable text files:", int((ok.n_files == 0).sum()))
    print("\nText files per package:\n", ok.n_files.describe())
