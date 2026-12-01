import sys
from pathlib import Path
import numpy as np
import pandas as pd
from tqdm import tqdm
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.model_selection import GroupShuffleSplit, train_test_split
sys.path.insert(0, str(Path(__file__).parent))
from safe_reader import read_package

D = Path.home() / "malpkg-detect/data"
df = pd.read_csv(D / "clusters.csv")
df["date"] = pd.to_datetime(df["date"])
docs = []
for p in tqdm(df.path):
    f = read_package(p)
    t = "\n".join(v for k, v in sorted(f.items()) if not k.endswith(("PKG-INFO", "METADATA")))
    docs.append(t[:100_000])
X = TfidfVectorizer(token_pattern=r"[A-Za-z_][A-Za-z0-9_]+", min_df=2,
                    max_features=200_000, sublinear_tf=True).fit_transform(docs)
sim = (X @ X.T).toarray()
np.fill_diagonal(sim, 0)

g = df.groupby("c80").agg(n=("path", "size"), pkgs=("package", "nunique"),
                          first=("date", "min"), last=("date", "max"))
g["span_days"] = (g["last"] - g["first"]).dt.days
print("Biggest campaigns (threshold 0.8):\n", g.sort_values("n", ascending=False).head(8))
print("\nMedian span of clusters with 5+ samples (days):", g[g.n >= 5].span_days.median())

idx = np.arange(len(df))
splits = {}
splits["random 70/30"] = train_test_split(idx, test_size=0.3, random_state=0)
splits["time (train < 2024)"] = (idx[df.date < "2024-01-01"], idx[df.date >= "2024-01-01"])
splits["cluster-held-out"] = next(GroupShuffleSplit(n_splits=1, test_size=0.3, random_state=0).split(idx, groups=df.c80))

print("\nSplit | train | test | test samples with a train near-duplicate (sim>=0.9) | (>=0.8) | median max-sim")
for name, (tr, te) in splits.items():
    m = sim[np.ix_(te, tr)].max(axis=1)
    print(f"{name} | {len(tr)} | {len(te)} | {(m >= 0.9).mean():.1%} | {(m >= 0.8).mean():.1%} | {np.median(m):.2f}")
