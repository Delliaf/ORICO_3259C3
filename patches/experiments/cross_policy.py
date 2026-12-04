"""Narrow opt-in policy for exactly the W08.18 seven-module image.

Keep the unchanged-W1 default for all historical qualification entry points.
A caller cannot supply a different image just by changing a manifest.
"""
import hashlib
BASELINE="6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f"
JOINT="9c7c2fc197fa4736a3960abdde168f5a13628629eb639abc9578b10f9b858c50"
W1_ONLY="28d8c8134553b1d1d6a7e21eb538400828b03d34878009e51d64360bf8a05f3d"
def require(ok,msg):
    if not ok:raise ValueError(msg)
def check_hashes(raw,packed):
    require(hashlib.sha256(raw).hexdigest()==BASELINE and
            hashlib.sha256(packed).hexdigest()==JOINT,"cross-window exact image pin")
def check(raw,packed,manifest):
    import w1_eval as w1
    base=w1.base
    check_hashes(raw,packed)
    require(manifest["id"]=="EXP-20261203-w08-cross-window","cross-window manifest id")
    require(base.packer.build(raw,manifest)[0]==packed,"cross-window manifest/image mismatch")
    edits=[e for e in manifest["edits"] if e["window"]=="W1"]
    require(len(edits)==len(w1.REGISTRY),"cross-window W1 inventory")
    for e,(_,start,size,caller,old,new) in zip(edits,w1.REGISTRY):
        require(type(e["bank"]) is int and e["bank"]==0 and int(e["offset"],16)==start and
                len(bytes.fromhex(e["expected"]))==len(bytes.fromhex(e["replacement"]))==size and
                base.legacy.sha(bytes.fromhex(e["expected"]))==old and
                base.legacy.sha(bytes.fromhex(e["replacement"]))==new,"cross-window W1 registry")
    standalone,_=base.packer.build(raw,w1.manifest(edits))
    require(base.legacy.sha(standalone)==W1_ONLY,"cross-window W1-only hash")
    return standalone
