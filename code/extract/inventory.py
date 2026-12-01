import re
from pathlib import Path
import pandas as pd

ROOT = Path.home() / "malpkg-detect/data/malicious-software-packages-dataset/samples/pypi"
pat = re.compile(r"^(\d{4}-\d{2}-\d{2})-(.+)\.zip$")
rows = []
for z in ROOT.rglob("*.zip"):
    parts = z.relative_to(ROOT).parts
    if len(parts) not in (3, 4):
        continue
    m = pat.match(z.name)
    rows.append(dict(category=parts[0], package=parts[1],
                     version=parts[2] if len(parts) == 4 else "",
                     layout=len(parts),
                     date=m.group(1) if m else None,
                     size_kb=z.stat().st_size / 1024, path=str(z)))
df = pd.DataFrame(rows)
df["date"] = pd.to_datetime(df["date"], errors="coerce")
out = Path.home() / "malpkg-detect/data/pypi_inventory.csv"
df.to_csv(out, index=False)

print("Total samples:", len(df))
print("Unique packages:", df.package.nunique())
print("Unparsed dates:", df.date.isna().sum())
print("\nBy category:\n", df.category.value_counts())
print("\nDate range:", df.date.min(), "to", df.date.max())
print("\nSamples per year:\n", df.date.dt.year.value_counts().sort_index())
print("\nSamples per month (top 12 busiest):\n",
      df.date.dt.to_period("M").value_counts().head(12))
print("\nSize (KB) summary:\n", df.size_kb.describe())
print("\nPackages with most versions:\n", df.package.value_counts().head(10))
print("\nSaved:", out)
