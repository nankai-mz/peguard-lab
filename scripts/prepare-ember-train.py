"""Decode complete records from archived EMBER training member prefixes only."""
import csv, hashlib, json, re, struct, zlib, zipfile
from pathlib import Path
from collections import Counter
import numpy as np
import thrember

base=Path('results/ember-20261217')
old=Path('results/public-yara-expansion-20261203/independent-retest')
def sha(b):
    return hashlib.sha256(b).hexdigest()

def historic():
    ids=set((old/'independence-exclusion-sha256.txt').read_text(encoding='utf-8-sig').split())
    for p in [old/'public-yara-joint-retest-evidence.zip',Path('results/joint-evaluation-20261203/peguard-joint-evaluation-evidence.zip')]:
        with zipfile.ZipFile(p) as z:
            ids.update(x['sha256'] for x in csv.DictReader(z.read('manifest.csv').decode('utf-8-sig').splitlines()))
    for p in [old/'online-report-review-20261203.csv',Path('results/virusshare-intake-20261201/virusshare-149-label-review.csv'),Path('results/course-rules-2026-11-30/public-yara-smoke/reference-manifest.csv')]:
        ids.update(x['sha256'] for x in csv.DictReader(p.read_text(encoding='utf-8-sig').splitlines()))
    if not all(re.fullmatch('[a-fA-F0-9]{64}',h) for h in ids):
        raise ValueError('historical hashes')
    return {h.lower() for h in ids}

def records(b,name):
    n,m=struct.unpack_from('<HH',b,26)
    if b[:4]!=b'PK\x03\x04' or b[30:30+n].decode()!=name or struct.unpack_from('<H',b,8)[0]!=8:
        raise ValueError(name)
    dec=zlib.decompressobj(-15)
    pending=b''
    for i in range(30+n+m,len(b),65536):
        lines=(pending+dec.decompress(b[i:i+65536])).split(b'\n')
        pending=lines.pop()
        for line in lines:
            yield json.loads(line)

def main():
    excluded=historic()
    seen=set()
    vectors=set()
    extractor=thrember.PEFeatureExtractor()
    parts=json.loads((base/'ranges.json').read_bytes())
    if sorted((p['id'],p['arch']) for p in parts)!=[(i,a) for i in (0,13,26,39) for a in ('Win32','Win64')]:
        raise ValueError('training shards')
    dest=base/'vectors'
    dest.mkdir(exist_ok=True)
    with (dest/'X_train.dat').open('wb') as xf,(dest/'y_train.dat').open('wb') as yf,(dest/'index.csv').open('w',newline='') as f:
        w=csv.writer(f)
        w.writerow(['sha256','vector_sha256','week','arch','label','split'])
        for p in sorted(parts,key=lambda p:p['id']):
            week,arch=p['id'],p['arch']
            split={0:'train',13:'train',26:'early_stop',39:'calibration'}[week]
            b=(base/f'{arch}-{week}.bin').read_bytes()
            if len(b)!=p['length'] or not p['name'].endswith(arch+'_train.jsonl'):
                raise ValueError('invalid shard')
            p['range_sha256']=sha(b)
            count=Counter()
            for row in records(b,p['name']):
                count['complete']+=1
                h=row['sha256'].lower()
                if row['week_id']!=week or row['file_type']!=arch or not re.fullmatch('[0-9a-f]{64}',h):
                    raise ValueError('invalid metadata')
                y=row['label']
                if y not in (0,1):
                    count['unlabelled']+=1
                    continue
                if h in excluded or h in seen:
                    count['excluded_or_duplicate']+=1
                    continue
                seen.add(h)
                x=np.asarray(extractor.process_raw_features(row),dtype=np.float32)
                if x.shape!=(2568,) or not np.isfinite(x).all():
                    raise ValueError('invalid vector')
                vh=sha(x.tobytes())
                if vh in vectors:
                    count['duplicate_vector']+=1
                    continue
                vectors.add(vh)
                xf.write(x.tobytes())
                yf.write(struct.pack('<i',y))
                w.writerow([h,vh,week,arch,y,split])
                count[str(y)]+=1
            p['counts']=dict(count)
            print(p['name'],count,flush=True)
    (base/'exclude-sha256.txt').write_text(''.join(h+'\n' for h in sorted(excluded|seen)))
    (base/'sources.json').write_text(json.dumps(dict(parts=parts,historical=len(excluded),all_exclusions=len(excluded|seen),retained=len(vectors)),indent=2))
if __name__=='__main__':
    main()

