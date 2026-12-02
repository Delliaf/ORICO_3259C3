#!/usr/bin/env python3
"""Verify donor UAS descriptor candidates, normalized only iInterface."""
import hashlib,json,re,sys
from pathlib import Path
from donor_diff import load
def descriptors(c):
    out=[]
    for m in re.finditer(rb'\x09\x04\x00\x01\x04\x08\x06\x62',c):
        p=m.start();q=p+9;eps=[]
        for i in range(4):
            assert c[q:q+2]==b'\x07\x05' and c[q+3]&3==2
            ep=c[q+2];size=int.from_bytes(c[q+4:q+6],'little');q+=7;ss=False
            if c[q:q+2]==b'\x06\x30':ss=True;q+=6
            assert c[q:q+2]==b'\x04\x24';pipe=c[q+2];q+=4
            eps.append([ep,size,pipe,ss])
        assert [x[2] for x in eps]==[1,2,3,4]
        out.append({'cpu':f'{p:04X}','span':q-p,'ep':eps,'normalized_sha256':hashlib.sha256(c[p:p+8]+b'\0'+c[p+9:q]).hexdigest()})
    return out
d=load(Path(sys.argv[1]));result={v:descriptors(d[v][2]) for v in ('158.1.0.2','158.1.0.3','158.1.0.4')}
assert result['158.1.0.2']==result['158.1.0.3']==[] and len(result['158.1.0.4'])==2
Path(sys.argv[2]).write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(result)
