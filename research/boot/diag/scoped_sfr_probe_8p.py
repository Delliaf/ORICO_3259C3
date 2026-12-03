"""Reproduce the DIAG.8p exact-site SFR byte-write experiment in isolated scratch.

Not a hardware/peripheral model or candidate firmware. Input is pinned EMU
cpu.c; never edits a tracked worktree. Two opt-in modes permit only the
observed MOV-direct-immediate sites and store their literal bytes.
"""
import argparse,hashlib
from pathlib import Path
ORIGINAL_SHA="9f54fb61e3ae08b7ed56e761541cb401e42967a6733bfea7c7831c51b2182063"
PREFIX="static void wr(struct step *t,unsigned a,uint8_t v) {\n"
TH1="""    /* DIAG.8p exact-site stock observations; opaque SFR byte retention only.
     * No timer, UART completion, clock or hardware semantics assumed. */
    if (t->startup_latches==6 && a==0x8d && t->f.opcode==0x75 &&
        ((t->f.pc==0xdd2c && v==0xf9) ||
         (t->f.pc==0xddcb && v==0xf2))) {
        direct_put(&t->s,a,v);
        return;
    }
"""
E8="""    /* Stock LJMP BB52->002E, branch at 002E, literal at 0031.
     * Vendor-specific register semantics unresolved. */
    if (t->startup_latches==6 && t->f.pc==0x0031 && t->f.opcode==0x75 &&
        a==0xe8 && v==0x03) {
        direct_put(&t->s,a,v);
        return;
    }
"""
def apply(src,dst,mode):
    a=src.resolve();b=dst.resolve()
    # Restrict to preexisting private disposable DIAG scratch only.
    if "/scratch/diag/" not in str(a) or "/scratch/diag/" not in str(b):
        raise ValueError("DIAG private scratch required")
    if a==b:raise ValueError("input must be immutable")
    data=a.read_bytes()
    if hashlib.sha256(data).hexdigest()!=ORIGINAL_SHA:raise ValueError("pinned original core source mismatch")
    s=data.decode("utf8")
    if s.count(PREFIX)!=1:raise ValueError("unexpected cpu.c layout")
    extra="" if mode=="none" else TH1+(E8 if mode=="two-site" else "")
    target=s.replace(PREFIX,PREFIX+extra)
    if not b.parent.exists() or b.is_symlink():raise ValueError("destination must preexist in scratch")
    b.write_text(target,encoding="utf8")
    return hashlib.sha256(target.encode()).hexdigest()
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("original",type=Path);p.add_argument("scratch_cpu",type=Path)
    p.add_argument("--mode",choices=("none","th1-only","two-site"),default="two-site")
    args=p.parse_args()
    print(args.mode,apply(args.original,args.scratch_cpu,args.mode))
