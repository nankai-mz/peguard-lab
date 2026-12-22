from pathlib import Path
import zipfile,io,json
base=Path('results/ember-20261217/external-v1')
items=[]
for arch in ('Win32','Win64'):
    tree=next(e for e in json.loads((base/'tree.json').read_bytes()) if e['path']==arch+'_test.zip')
    size=tree['size']
    tail=(base/f'{arch}-tail.bin').read_bytes()
    class RemoteTail(io.BytesIO):
        def tell(self):
            return super().tell()+size-len(tail)
        def seek(self,offset,whence=0):
            if whence==0:
                offset-=size-len(tail)
            super().seek(offset,whence)
            return self.tell()
    with zipfile.ZipFile(RemoteTail(tail)) as z:
        members=sorted(z.infolist(),key=lambda i:i.filename)
        print(arch,len(members),members[0].filename,members[-1].filename)
        for j in (0,len(members)//2,len(members)-1):
            member=members[j]
            start=member.header_offset
            print(member.filename,start,member.compress_size)
            assert member.filename.endswith(arch+'_test.jsonl') and member.compress_type==8
            items.append(dict(arch=arch,id=j,start=start,length=4*1024**2,size=size,name=member.filename,lfs_sha256=tree['lfs']['oid']))
(base/'ranges.json').write_text(json.dumps(items,indent=2))



