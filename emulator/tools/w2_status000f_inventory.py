"""Original W2 XDATA 000F literal access inventory and native source probes.

Read-only original W2 CODE and optionally pinned private Ghidra pcode.tsv.
A listing of literal DPTR+#000F does not prove global alias coverage.
Native probes execute five original writer/conditional-reader instruction
sequences with strictly scoped *synthetic RAM mirror* for XDATA000F.
The mirror's post-write value does not qualify chip register/W1C semantics.
"""
import argparse
import csv
from dataclasses import dataclass, replace
import hashlib
import itertools
import json
from pathlib import Path

from emulator.hardware.bus import Bus, BusFault, BusState, Region
from emulator.memory.spi import parse
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession
from emulator.tools.w2_bab8 import BASELINE, digest, verify_baseline

PRIVATE_PCODE_SHA256="26c6b679c8a9324b2a7d45d05354db1888867d5096b32e6ea7c5b57c5510d05b"
DPTR_LITERAL_SITES=(0x4afa,0x4b0a,0x712c,0x7144,0x7155,0x9153,
                    0x9166,0x97a7,0xb369,0xb375,0xb7f2,0xb7fc,0xce9c)
STATUS_READ_SITES=(0x4afd,0x4b0d,0x712f,0x7147,0x7158,0x9156,
                   0x9169,0xb36c,0xb378,0xb7f5,0xb7ff)
DIRECT_WRITER_SITES=((0x714d,0x01),(0x916f,0x01),
                     (0x97ac,0x01),(0xcea1,0x20))
ITERATED_WRITER_SITES=((0xdb80,0x000c),(0xdb82,0x000d),
                       (0xdb84,0x000e),(0xdb86,0x000f))
SOURCE_ANCHORS=(
    (0x7144, "90 00 0f e0 30 e0 0a 74 01 f0"),
    (0x9166, "90 00 0f e0 30 e0 10 74 01 f0"),
    (0x97a7, "90 00 0f 74 01 f0"),
    (0xce9c, "90 00 0f 74 20 f0"),
    (0xdb7b, "90 00 0c 74 ff f0 a3 f0 a3 f0 a3 f0 22"),
)
INITIAL_VALUES=(0x00,0x10,0x11,0xff)
SEMANTICS=("ram-mirror","w1c-counterfactual")
PROBES={
 "7144-bit0-conditional":(0x7144,0x714e,0x7155),
 "9166-bit0-conditional":(0x9166,0x9170,0x917d),
 "97a7-software-01":(0x97a7,0x97ad,None),
 "ce9c-software-20":(0xce9c,0xcea2,None),
 "db7b-iterate-ff":(0xdb7b,0xffff,None),
}
WRITER_NAMES=tuple(PROBES)

def classify(code,starts=None):
    if not isinstance(code,bytes) or len(code)!=65520:
        raise ValueError("complete original W2 CODE required")
    found=tuple(i for i in range(len(code)-2) if code[i:i+3]==b"\x90\x00\x0f")
    if found!=DPTR_LITERAL_SITES:
        raise AssertionError(("original literal DPTR sites changed",found))
    for site,pat in SOURCE_ANCHORS:
        target=bytes.fromhex(pat)
        if code[site:site+len(target)]!=target:
            raise AssertionError(("original machine-code writer mismatch",hex(site)))
    if starts is not None:
        required=DPTR_LITERAL_SITES+STATUS_READ_SITES+tuple(pc for pc,_ in DIRECT_WRITER_SITES)+tuple(pc for pc,_ in ITERATED_WRITER_SITES)
        missing=tuple(pc for pc in required if pc not in starts)
        if missing:raise AssertionError(("Ghidra instruction-boundary evidence missing",missing))
    return {
        "literal_dptr_000f":["0x%04X"%pc for pc in DPTR_LITERAL_SITES],
        "literal_dptr_000f_count":len(DPTR_LITERAL_SITES),
        "status_reads":["0x%04X"%pc for pc in STATUS_READ_SITES],
        "explicit_status_writes":[{"pc":"0x%04X"%pc,"value":"0x%02X"%val} for pc,val in DIRECT_WRITER_SITES],
        "db7b_incremented_dptr_writes":[{"pc":"0x%04X"%pc,"address":"0x%04X"%addr,"value":"0xFF"} for pc,addr in ITERATED_WRITER_SITES],
        "direct_writes_to_000f_with_constant_0x10":0,
        "global_indirect_alias_writers_proven_exhaustive":False,
    }

def load_verified_ghidra_pcode(path):
    if path is None:return None
    h=hashlib.sha256()
    with Path(path).open("rb") as f:
        for chunk in iter(lambda:f.read(1024*1024),b""):h.update(chunk)
    if h.hexdigest()!=PRIVATE_PCODE_SHA256:
        raise ValueError("private independent Ghidra pcode export changed")
    starts=set()
    with Path(path).open(encoding="utf-8") as f:
        for row in csv.reader(f,delimiter="\t"):
            if row and row[0]=="I":starts.add(int(row[1]))
    if len(starts)!=29363:
        raise AssertionError(("Ghidra instruction count changed",len(starts)))
    return starts

@dataclass(frozen=True)
class StatusState(BusState):
    sites:tuple

def permitted(initial):
    if type(initial) is not int or initial not in INITIAL_VALUES:
        raise ValueError("explicit initial byte needed; not a hardware default")
    return frozenset((
        (0x7147,"r",0x000f,initial),
        (0x9169,"r",0x000f,initial),
        (0x714d,"w",0x000f,0x01),
        (0x916f,"w",0x000f,0x01),
        (0x97ac,"w",0x000f,0x01),
        (0xcea1,"w",0x000f,0x20),
        (0xdb80,"w",0x000c,0xff),
        (0xdb82,"w",0x000d,0xff),
        (0xdb84,"w",0x000e,0xff),
        (0xdb86,"w",0x000f,0xff),
    ))

class StatusBus(Bus):
    def __init__(self,initial,semantics="ram-mirror"):
        if semantics not in SEMANTICS:raise ValueError("select explicit counterfactual status write semantics")
        self.semantics=semantics
        self.allowed=permitted(initial)
        super().__init__((Region(0x000c,0x000e,"DB7B original explicit writes; no physical semantics",reset=0),
                          Region(0x000f,0x000f,"synthetic 000F RAM mirror; hardware W1C unknown",reset=initial)))
        self.profile=digest((self.profile,sorted(self.allowed),semantics,"W2-XDATA000F-native-write-v2"))
        self.sites=[];self._pc=None

    def _checked(self,op,address,value):
        site=(self._pc,op,address,value)
        if self._pc is None or site not in self.allowed:
            raise BusFault("not original exact site/value "+repr(site))
        self.sites.append(site)

    def read(self,address):
        value=self.values.get(address)
        self._checked("r",address,value)
        return super().read(address)

    def write(self,address,value):
        self._checked("w",address,value)
        old=self.values[address]
        done=super().write(address,value)
        if address==0x000f and self.semantics=="w1c-counterfactual":
            # Alternative register model only; NOT a silicon claim.
            self.values[address]=old & (~value&255)
        return done

    def inject(self,*args):raise ValueError("physical/status injection not available")
    def schedule(self,*args):raise ValueError("unqualified event scheduling forbidden")

    def step(self,cpu):
        if cpu.bus is not self or self._pc is not None:raise ValueError("exclusive CPU/status bus")
        self._pc=cpu.pc
        try:op=cpu.step()
        finally:self._pc=None
        if op["reason"]=="ok":self.advance()
        return op

    def snapshot(self):
        return StatusState(**vars(super().snapshot()),sites=tuple(self.sites))

    def validate(self,state):
        super().validate(state)
        if not isinstance(state,StatusState) or state.pending or state.serial or type(state.sites) is not tuple or len(state.trace)!=len(state.sites):
            raise ValueError("invalid original status ledger")
        v={a:r.reset for a,r in self.rules.items()}
        prior=-1
        for site,(tick,operation,address,value,outcome) in zip(state.sites,state.trace):
            if type(site) is not tuple or site not in self.allowed or type(tick) is not int or not prior<=tick<=state.tick:
                raise ValueError("historical original-site violation")
            prior=tick
            pc,op,a,x=site
            if (address,operation,value,outcome)!=(a,"read" if op=="r" else "write",x,"ok"):
                raise ValueError("status trace/site mismatch")
            if op=="r":
                if v[a]!=x:raise ValueError("status read was not produced by model state")
            else:v[a]=(v[a] & (~x&255)) if a==0x000f and self.semantics=="w1c-counterfactual" else x
        if v!=dict(state.values):raise ValueError("status mirror not derived from original writes")

    def restore(self,state):
        self.validate(state)
        super().restore(state)
        self.sites=list(state.sites)

def run_case(im,bank,register_bank,initial,kind,semantics):
    code=im.code(bank,2)
    classify(code)
    start,write_stop,skip_stop=PROBES[kind]
    b=StatusBus(initial,semantics)
    with CpuSession(CodeMap.image_view(im,bank,2),start,bus=b,ie_map=(),
                    startup_latches="w2-reconnect") as cpu:
        s=cpu.snapshot()
        i=bytearray(s.iram);r=bytearray(s.sfr)
        i[0x70:0x72]=bytes((0xff,0xff))
        r[1]=0x71;r[0x50]=register_bank*8
        cpu.restore(replace(s,iram=bytes(i),sfr=bytes(r)))
        initial_snap=cpu.snapshot()
        stop=skip_stop if skip_stop is not None and not(initial&1) else write_stop
        def execute():
            pcs=[]
            for _ in range(16):
                if cpu.pc==stop:break
                step=b.step(cpu)
                if step["reason"]!="ok":raise AssertionError(("native original status writer trapped",kind,step))
                pcs.append(step["pc"])
            else:raise AssertionError(("native writer timeout",kind,hex(cpu.pc)))
            actual=[x for x in b.sites if x[1]=="w"]
            if kind=="7144-bit0-conditional":
                expect=([(0x714d,"w",0xf,1)] if initial&1 else [])
                reads=[(0x7147,"r",0xf,initial)]
            elif kind=="9166-bit0-conditional":
                expect=([(0x916f,"w",0xf,1)] if initial&1 else [])
                reads=[(0x9169,"r",0xf,initial)]
            elif kind=="97a7-software-01":
                expect=[(0x97ac,"w",0xf,1)];reads=[]
            elif kind=="ce9c-software-20":
                expect=[(0xcea1,"w",0xf,0x20)];reads=[]
            else:
                expect=[(pc,"w",addr,0xff) for pc,addr in ITERATED_WRITER_SITES];reads=[]
            assert b.sites==reads+expect,(kind,b.sites,reads,expect)
            assert all(a in [0xc,0xd,0xe,0xf] for a in b.values)
            if semantics=="ram-mirror":
                want=(expect[-1][-1] if expect else initial)
            else:
                want=initial
                for pc,op,addr,value in expect:
                    if addr==0xf:want=want & (~value&255)
            assert b.values[0xf]==want,(kind,semantics,b.values[0xf],want)
            if kind=="db7b-iterate-ff":assert all(b.values[a]==0xff for a in (0xc,0xd,0xe))
            return {
                "writer":kind,"write_semantics":semantics,"original_pc_start":"0x%04X"%start,
                "original_pc_stop":"0x%04X"%stop,
                "retired_original_instructions":len(pcs),
                "initial_status_hex":"%02X"%initial,
                "model_postwrite_status_hex":"%02X"%b.values[0xf],
                "original_writes":[("0x%04X"%pc,"0x%04X"%addr,"%02X"%val) for pc,op,addr,val in expect],
                "conditional_software_write":bool(expect) if skip_stop is not None else None,
                "hardware_status_after_write_qualified":False
            }
        result=execute();end=(cpu.snapshot(),b.snapshot())
        cpu.restore(initial_snap);b.restore(initial_snap.bus)
        assert execute()==result
        assert end==(cpu.snapshot(),b.snapshot())
        return {"bank":bank,"register_bank":register_bank,"initial":initial,"kind":kind,"semantics":semantics,"result":result,"exact_replay":True}

def compare(raw,pcode=None):
    image=parse(raw,BASELINE)
    ghidra=load_verified_ghidra_pcode(pcode)
    inventories=[classify(image.code(bank,2),ghidra) for bank in (0,1)]
    assert inventories[0]==inventories[1]
    cases=[run_case(image,bank,rb,initial,kind,semantics) for bank,rb,initial,kind,semantics in
           itertools.product((0,1),range(4),INITIAL_VALUES,WRITER_NAMES,SEMANTICS)]
    assert len(cases)==320
    half=len(cases)//2
    assert [{**r,"bank":0} for r in cases[:half]]==[{**r,"bank":0} for r in cases[half:]]
    counts={
        "native_case_count":len(cases),
        "exact_in_process_replays":len(cases),
        "original_native_retired_instructions":sum(r["result"]["retired_original_instructions"] for r in cases),
        "status_write_cases":sum(bool(r["result"]["original_writes"]) for r in cases),
        "conditional_no_write_cases":sum(not r["result"]["original_writes"] for r in cases),
        "original_writes":sum(len(r["result"]["original_writes"]) for r in cases),
        "Ghidra_checked_original_instruction_starts":len(ghidra) if ghidra is not None else None
    }
    assert counts["status_write_cases"]==256 and counts["conditional_no_write_cases"]==64
    counts["ram_mirror_cases"]=sum(r["semantics"]=="ram-mirror" for r in cases)
    counts["counterfactual_w1c_cases"]=sum(r["semantics"]=="w1c-counterfactual" for r in cases)
    assert counts["ram_mirror_cases"]==counts["counterfactual_w1c_cases"]==160
    return {
        "baseline_sha256":BASELINE,"native_cpu_abi":15,
        "owner_original_untouched":True,
        "original_w2_code_views":2,"cross_view_equal":True,
        "ghidra_source_sha256":PRIVATE_PCODE_SHA256 if ghidra is not None else None,
        "inventory":inventories[0],"counts":counts,
        "matrix_sha256":digest(cases),
        "hardware_validated":False,"write_models":["ram-mirror","w1c-counterfactual"],"physical_write_semantics_confirmed":False,
        "scope":"original W2 literal DPTR 000F sites and the original source-level 000F writes incl DB7B incremented DPTR; bounded native 8051 execution under two explicit opposing RAM-mirror vs W1C-hypothesis XDATA models; not exhaustive indirect alias/IRQ and neither model is hardware-confirmed"
    }

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("archive",type=Path)
    p.add_argument("--pcode",type=Path,help="verified private original W2 Ghidra pcode TSV (optional)")
    p.add_argument("--out",type=Path,required=True)
    opt=p.parse_args(argv)
    if opt.out.exists():p.error("output must be a new private file")
    d=compare(verify_baseline(opt.archive),opt.pcode)
    with opt.out.open("x") as f:json.dump(d,f,indent=2,sort_keys=True);f.write("\n")
    print("Original W2 status000F inventory",d["counts"],d["matrix_sha256"])

if __name__=="__main__":main()
