"""Evaluate the locked baseline on time-held-out public feature prefixes."""
import csv, json, runpy, re, hashlib
from collections import Counter
from pathlib import Path
import numpy as np
import lightgbm as lgb
import thrember

base=Path("results/ember-20261217")
out=base/"external-v1"
sha=lambda b: hashlib.sha256(b).hexdigest()
lock=json.loads((base/"holdout-prep/inventory-summary.json").read_bytes())
for name,digest in lock["baseline"].items():
    if sha(Path(name).read_bytes())!=digest: raise ValueError(name)
threshold=lock["threshold"]
model=lgb.Booster(model_str=Path("models/ember-pe.txt").read_text())
assert threshold==0.9843295140312757 and model.num_feature()==2568
records=runpy.run_path("scripts/prepare-ember-train.py")["records"]
extractor=thrember.PEFeatureExtractor()
excluded=set((base/"exclude-sha256.txt").read_text().split())
train=list(csv.DictReader((base/"vectors/index.csv").open()))
assert len(train)==40733 and all(i["sha256"] in excluded for i in train)
vectors={i["vector_sha256"] for i in train}
seen=set()
parts=json.loads((out/"ranges.json").read_bytes())
assert sorted((p["arch"],p["id"]) for p in parts)==[(a,j) for a in ("Win32","Win64") for j in (0,6,11)]
rows=[]
X=[]
for p in parts:
    arch,j=p["arch"],p["id"]
    b=(out/f"{arch}-{j}.bin").read_bytes()
    assert len(b)==p["length"]==4194304 and p["name"].endswith(arch+"_test.jsonl")
    p["digest"]=sha(b)
    counts=p["counts"]=Counter()
    for row in records(b,p["name"]):
        counts["complete"]+=1
        h=row["sha256"].lower()
        y=row["label"]
        assert re.fullmatch("[0-9a-f]{64}",h) and row["week_id"]==52+j and row["file_type"]==arch
        if y not in (0,1): counts["unlabelled"]+=1; continue
        if h in excluded or h in seen: counts["excluded"]+=1; continue
        seen.add(h)
        x=np.asarray(extractor.process_raw_features(row),dtype=np.float32)
        assert x.shape==(2568,) and np.isfinite(x).all()
        v=sha(x.tobytes())
        if v in vectors: counts["duplicate_vector"]+=1; continue
        vectors.add(v)
        X.append(x)
        rows.append((h,v,arch,52+j,y))
        counts["accepted"]+=1
    print(arch,j,counts,flush=True)
pred=model.predict(np.stack(X),num_threads=4)
assert np.isfinite(pred).all()
with (out/"feature-index.local.csv").open("w",newline="") as f:
    w=csv.writer(f)
    w.writerow(["sha256","vector_sha256","arch","week","label"])
    w.writerows(rows)
def report(group):
    c=Counter(("tp" if score>=threshold else "fn") if y else ("fp" if score>=threshold else "tn")
              for (_,_,a,j,y),score in zip(rows,pred) if group in ("all",a,j))
    return dict(n=sum(c.values()),tp=c["tp"],fn=c["fn"],fp=c["fp"],tn=c["tn"],
                recall=c["tp"]/(c["tp"]+c["fn"]),fpr=c["fp"]/(c["fp"]+c["tn"]))
metrics={k:report(k) for k in ("all","Win32","Win64",52,58,63)}
print(metrics)
(out/"metrics.json").write_text(json.dumps(dict(baseline=lock["baseline"],threshold=threshold,metrics=metrics,parts=parts,index_sha256=sha((out/"feature-index.local.csv").read_bytes())),indent=2))

