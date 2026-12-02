# Execute same test body using sparse, hash-verified code fragments; guard on every missing byte.
import json, hashlib, sys
from pathlib import Path
from vm_w1 import VM
f=json.loads(Path('fragments.json').read_text());c={}
for a,b in f.items():
    for i,v in enumerate(bytes.fromhex(b)):
        p=int(a,16)+i
        assert p not in c or c[p]==v
        c[p]=v
source=Path('raid22_test.py').read_text()
source=source.replace('from audit import load\nfrom window1_codec import transform, verify_inner\nfrom info22_test import VM','from vm_w1 import VM')
start=source.index('    a=ap.parse_args();');end=source.index('    with tempfile.TemporaryDirectory()',start)
source=source[:start]+'    a=ap.parse_args();c=PRIVATE_SPARSE_CODE\n'+source[end:]
assert hashlib.sha256(Path('vm_w1.py').read_bytes()).hexdigest()=='814ff9bf97790a4d59a6b0d961480fb1e86f9b7c89acb8a20df93ce772f94c3e'
print('sparse bytes',len(c),flush=True)
sys.argv=['raid22_test.py','not-used',sys.argv[1]]
exec(compile(source,'raid22_test.py','exec'),{'__file__':str(Path('raid22_test.py').resolve()),'__name__':'__main__','PRIVATE_SPARSE_CODE':c})
