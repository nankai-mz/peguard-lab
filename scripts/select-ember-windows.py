import csv,random,json,hashlib
from pathlib import Path
d=Path("results/ember-20261217/external-v1")
ids=set((d/"catalog-representatives.local.txt").read_text().split())
rows=list(csv.DictReader((d/"review2.local.csv").open(encoding="utf-8-sig")))
rng=random.Random(2026)
out=[]
for machine in ("332","34404"):
    pool=sorted(r["sha256"] for r in rows if r["machine"]==machine and r["sha256"] in ids)
    out.extend(rng.sample(pool,250))
assert len(set(out))==500
b=("\n".join(sorted(out))+"\n").encode()
(d/"windows-500.local.txt").write_bytes(b)
print(hashlib.sha256(b).hexdigest())
