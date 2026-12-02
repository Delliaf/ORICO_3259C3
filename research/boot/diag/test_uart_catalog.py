#!/usr/bin/env python3
import json, sys, hashlib
from pathlib import Path
from uart_catalog import catalog, decode, normalize

def run(root,backup):
    cat=catalog(root,backup); assert len(cat['sites'])==765
    literals=[s for s in cat['sites'] if 'text' in s]; assert len(literals)==243
    assert len({s['text'] for s in literals})==202
    expected={('9A66','971F'),('A93D','3DC5'),('AA26','3DB8'),('9FDB','3DE7')}
    assert expected <= {(s['site'],s['pointer']) for s in literals if s['view']=='W1b0'}
    tests=0
    for s in literals:
        text=s['text'].encode('ascii'); norm=normalize(text)[0]
        for sep in (b'\n',b'\r',b'\n\r',b'\r\n'):
            wire=norm.replace(b'\n',sep); raw=b'\xff\x00'+wire+b'\x00\xff'; hits=decode(cat,raw,1)
            if norm.strip():
                assert any(h['start']==2 and h['end']==2+len(wire) and any(c['site']==s['site'] and c['view']==s['view'] for c in h['candidates']) for h in hits), s
            else: assert not any(h['text']==norm.decode('ascii') for h in hits)
            tests+=1
    assert decode(cat,b'\xff\x00\x80',1)==[]; tests+=1
    assert normalize(b'A\n\nB\r\nC\n\rD')==(b'A\n\nB\nC\nD',[0,1,2,3,4,6,7,9,10]); tests+=1
    for s in literals:
        raw=s['text'].encode('ascii'); hits=decode(cat,raw,1)
        assert all(0<=h['start']<h['end']<=len(raw) for h in hits); tests+=1
    # Sanitized summary: no original full string catalog or raw captures in Git.
    return {'baseline_sha256':cat['baseline_sha256'],'counts':cat['counts'],'direct_transfers':len(cat['sites']),'literal_sites':len(literals),'unique_literal_strings':len({s['text'] for s in literals}),'tests':tests,'catalog_sha256':hashlib.sha256((json.dumps(cat,sort_keys=True,indent=2)+'\n').encode()).hexdigest(),'scope':'offline original bytes and synthetic serial captures; no live UART or device test'}
if __name__=='__main__':
    print(json.dumps(run(Path(sys.argv[1]),Path(sys.argv[2])),sort_keys=True,indent=2))
