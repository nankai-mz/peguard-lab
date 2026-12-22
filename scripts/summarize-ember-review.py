"""Summarize local candidates without exporting paths. Never run the scanner."""
from pathlib import Path
from collections import Counter
import json,csv,hashlib,pefile
base=Path('results/ember-20261217')
d=base/'external-v1'
sha=lambda b:hashlib.sha256(b).hexdigest()
def read(name):
    return list(csv.DictReader((d/name).read_text(encoding='utf-8-sig').splitlines()))
m=json.loads((d/'metrics.json').read_bytes())
for name,h in m['baseline'].items():
    assert sha(Path(name).read_bytes())==h
assert sha((d/'feature-index.local.csv').read_bytes())==m['index_sha256']
old=set((base/'exclude-sha256.txt').read_text().split())
external={i['sha256'] for i in read('feature-index.local.csv')}
assert len(external)==5643 and not old & external
exclude=old|external
rows=read('review2.local.csv')
assert len({r['sha256'] for r in rows})==len(rows) and sum(r['origin']=='prior' for r in rows)==650
assert not old.intersection(r['sha256'] for r in rows)
summary={'total':len(rows),'external_overlap':0,'by_origin':{},'catalog_arch':Counter(),'representative_arch':Counter(),'representative_sizes':Counter()}
groups=set()
reps=[]
for r in sorted(rows,key=lambda r:r['sha256']):
    h=r['sha256']
    summary['by_origin'].setdefault(r['origin'],Counter())[r['review']]+=1
    if h in exclude:
        summary['external_overlap']+=1
        continue
    if r['review']!='windows_catalog':continue
    b=Path(r['path']).read_bytes()
    assert sha(b)==h
    pe=pefile.PE(data=b,fast_load=True)
    assert pe.FILE_HEADER.Machine==int(r['machine'])
    sections=tuple(sha(s.get_data()) for s in pe.sections if s.Characteristics & 0x20000000 and len(s.get_data())>=512)
    pe.close()
    arch={'332':'x86','34404':'x64'}[r['machine']]
    summary['catalog_arch'][arch]+=1
    if not sections or sections in groups:continue
    groups.add(sections)
    reps.append(h)
    summary['representative_arch'][arch]+=1
    summary['representative_sizes'][sum(len(b)>=n for n in [131072,1048576,8388608])]+=1
summary['representatives']=len(reps)
summary['products']=len({r['product'] for r in rows if r['sha256'] in reps})
for name,values in [('exclude-next.txt',exclude),('catalog-representatives.local.txt',reps)]:
    data=('\n'.join(sorted(values))+'\n').encode()
    (d/name).write_bytes(data)
    summary[name]=dict(count=len(values),sha256=sha(data))
summary['review_sha256']=sha((d/'review2.local.csv').read_bytes())
(d/'inventory.json').write_text(json.dumps(summary,indent=2))
print(summary)
