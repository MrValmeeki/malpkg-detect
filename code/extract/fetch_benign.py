import sys, random, time, hashlib, re
from pathlib import Path
import pandas as pd
import requests
from tqdm import tqdm

N_RANDOM, N_POP = int(sys.argv[1]), int(sys.argv[2])

OUT = Path.home() / "malpkg-detect/data/benign"
OUT.mkdir(parents=True, exist_ok=True)

S = requests.Session()
S.headers["User-Agent"] = "student-research-malpkg-detect"

LO, HI = "2022-11-01", "2026-06-30"
MAX_BYTES = 2_000_000

random.seed(0)

# Get all PyPI package names
names = S.get(
    "https://pypi.org/simple/",
    headers={"Accept": "application/vnd.pypi.simple.v1+json"},
    timeout=120
).json()["projects"]

all_names = [p["name"] for p in names]

# Get popular packages
pop = []

try:
    r = S.get(
        "https://hugovk.github.io/top-pypi-packages/top-pypi-packages.min.json",
        timeout=60
    ).json()

    pop = [x["project"] for x in r["rows"]][:5000]

except Exception as e:
    print("Popular list failed:", e)

# Select packages
picks = [
    (n, "popular")
    for n in random.sample(pop, min(N_POP, len(pop)))
]

picks += [
    (n, "random")
    for n in random.sample(all_names, N_RANDOM)
]

rows = []

for name, src in tqdm(picks):
    try:
        j = S.get(
            f"https://pypi.org/pypi/{name}/json",
            timeout=30
        ).json()

        candidates = []

        for ver, files in j["releases"].items():
            for f in files:

                if (
                    f["packagetype"] == "sdist"
                    and not f.get("yanked")
                    and f["size"] <= MAX_BYTES
                    and LO <= f["upload_time_iso_8601"][:10] <= HI
                ):
                    candidates.append((ver, f))

        if not candidates:
            continue

        ver, f = random.choice(candidates)

        data = S.get(
            f["url"],
            timeout=60
        ).content

        # Verify downloaded archive
        if hashlib.sha256(data).hexdigest() != f["digests"]["sha256"]:
            continue

        fn = re.sub(
            r"[^A-Za-z0-9._-]",
            "_",
            f"{name}__{ver}.tar.gz"
        )

        path = OUT / fn
        path.write_bytes(data)

        rows.append(
            dict(
                package=name,
                version=ver,
                source=src,
                date=f["upload_time_iso_8601"][:10],
                size_kb=len(data) / 1024,
                path=str(path)
            )
        )

    except Exception:
        pass

    time.sleep(0.2)

df = pd.DataFrame(rows)

df.to_csv(
    OUT.parent / "benign_inventory.csv",
    index=False
)

print("Saved:", len(df), "packages")
print(df.source.value_counts())
print(df.date.str[:4].value_counts().sort_index())
print(df.size_kb.describe())
