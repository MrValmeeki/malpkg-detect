import sys
from pathlib import Path
import numpy as np
import pandas as pd
from tqdm import tqdm
from scipy.sparse.csgraph import connected_components
from sklearn.feature_extraction.text import TfidfVectorizer
sys.path.insert(0, str(Path(__file__).parent))
from safe_reader import read_package

D = Path.home() / "malpkg-detect/data"
inv = pd.read_csv(D / "pypi_inventory.csv")
rd = pd.read_csv(D / "readability.csv")
inv = inv.merge(rd[["path", "status", "n_chars"]], on="path")
inv = inv[(inv.status == "ok") & (inv.n_chars > 0)].reset_index(drop=True)

docs = []
for p in tqdm(inv.path):
    f = read_package(p)
    txt = "\n".join(v for k, v in sorted(f.items())
                    if not k.endswith(("PKG-INFO", "METADATA")))
    docs.append(txt[:100_000])

X = TfidfVectorizer(token_pattern=r"[A-Za-z_][A-Za-z0-9_]+", min_df=2,
                    max_features=200_000, sublinear_tf=True).fit_transform(docs)
sim = (X @ X.T).toarray()
inv["pkg_key"] = inv.package
print("Packages used:", len(inv))
for thr in [0.7, 0.8, 0.9, 0.95]:
    n, lab = connected_components(sim >= thr, directed=False)
    inv[f"c{int(thr*100)}"] = lab
    sizes = pd.Series(lab).value_counts()
    multi = inv.groupby(f"c{int(thr*100)}").package.nunique()
    print(f"\nThreshold {thr}: {n} clusters | singletons: {(sizes==1).sum()} "
          f"| largest: {sizes.iloc[0]} | clusters spanning >1 package: {(multi>1).sum()}")
    print("Top 5 cluster sizes:", sizes.head(5).tolist())
lab = inv["c80"]
top = lab.value_counts().head(3).index
for c in top:
    names = inv[lab == c].package.unique()
    print(f"\nCluster {c} (threshold 0.8): {len(names)} packages, e.g.", list(names[:8]))
inv.drop(columns=["pkg_key"]).to_csv(D / "clusters.csv", index=False)
print("\nSaved:", D / "clusters.csv")
