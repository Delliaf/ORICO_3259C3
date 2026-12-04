"""DIAG.8t historical owner MMIO 7058=0x54 vs original W2 native control flow.

One non-atomic owner 0.2.1 diagnostic result anchors a *byte value*, not
the simultaneous XDATA0002/IRAM bit07 state or its time of origin.
Original stock W2 CODE unmodified; no physical access in this test.
"""
import argparse,copy,itertools,json,sys
from pathlib import Path
from emulator.tools.w2_bab8 import BASELINE,verify_baseline
from emulator.memory.spi import parse
from foreground_chain_8r import case as chain_case
from x7058_writer_8s import one as writer_case

MMIO_SCHEMA="orico.diag.hardware.mmio.v1"
REPORT_SHA="bf1256779e338b0072ce867053536372f764d4e6e3b803793eb5eb13328cd290"
FIRMWARE_SHA="6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f"

def load_historical(path):
    j=json.loads(path.read_text())
    assert j["schema"]==MMIO_SCHEMA and j["source"]=="owner trial 0.2.1"
    assert j["source_hashes"]["report"]==REPORT_SHA
    assert j["source_hashes"]["flash_pass1"]==j["source_hashes"]["flash_pass2"]==FIRMWARE_SHA
    assert j["mmio"]["passes"]==2 and j["mmio"]["queries"]==10
    assert j["atomic"] is False and j["observer_effect"] is True and j["reset_default"] is False
    assert j["mmio"]["side_effects"]=="not independently characterized"
    obs=int(j["mmio"]["values_hex"]["7058"],16)
    assert obs==0x54 and (obs&0x10),("historical bit4 witness",obs)
    return obs,j

def run(image,observed):
    assert observed==0x54
    values={"owner_byte":observed,"bit4_cleared_counterfactual":observed&~0x10,
            "legacy_diagsynthetic":0x14}
    assert values=={"owner_byte":0x54,"bit4_cleared_counterfactual":0x44,
                     "legacy_diagsynthetic":0x14}
    matched=[];gate={key:[] for key in values};writers={key:[] for key in values}
    for bank,rb,x2,soft7,ptr in itertools.product((0,1),range(4),(0,16),(0,1),(0xc6ac,0x7f5d)):
        r={key:chain_case(image,bank,rb,x2,value,soft7,ptr) for key,value in values.items()}
        for name,value in r.items():
            assert value["x7058"]==values[name]
            assert value["shadow"]==bool((x2&16)==0 and (values[name]&16)!=0 and soft7==0)
            assert value["observed_next"]==(value["initial"] if value["shadow"] else "bb21")
            gate[name].append(value)
        def signature(item):
            return {k:v for k,v in item.items() if k not in ("x7058","xdata_sites")}
        assert signature(r["owner_byte"])==signature(r["legacy_diagsynthetic"])
        assert r["owner_byte"]["xdata_sites"]==r["legacy_diagsynthetic"]["xdata_sites"]
        if x2==0 and soft7==0:
            assert r["owner_byte"]["shadow"] and not r["bit4_cleared_counterfactual"]["shadow"]
            matched.append((bank,rb,x2,soft7,ptr))
        else:
            assert not r["bit4_cleared_counterfactual"]["shadow"]
    assert len(matched)==16
    for bank,rb,seed in itertools.product((0,1),range(4),(0,0x5a,0xff)):
        for name,value in values.items():
            result=writer_case(image,bank,rb,value,seed)
            assert result["result_x7058"]==(value|4)
            assert ((result["result_x7058"]^value)&16)==0
            writers[name].append(result)
    summary={}
    for name in values:
        summary[name]=dict(input_byte=f"{values[name]:02x}",gate_cases=len(gate[name]),
            original_gate_instructions=sum(r["steps"] for r in gate[name]),
            shadow_saves=sum(r["shadow"] for r in gate[name]),
            restored_original_callback=sum(r["observed_next"]==r["initial"] for r in gate[name]),
            bb21_selected=sum(r["observed_next"]=="bb21" for r in gate[name]),
            writer_cases=len(writers[name]),
            writer_original_instructions=sum(r["original_steps"] for r in writers[name]),
            writer_preserved_bit4=sum(bool((r["initial_x7058"]^r["result_x7058"])&16)==False for r in writers[name]),
            writer_results=sorted({f"{r['result_x7058']:02x}" for r in writers[name]}))
    assert summary["owner_byte"]["shadow_saves"]==summary["legacy_diagsynthetic"]["shadow_saves"]==16
    assert summary["bit4_cleared_counterfactual"]["shadow_saves"]==0
    return dict(baseline=BASELINE,historical_mmio_byte=f"{observed:02x}",
                historical_report_sha256=REPORT_SHA,mmio_passes=2,non_atomic=True,observer_effect=True,
                sample_same_time_as_xdata2=False,code_origin_of_bit4="unresolved",
                conditions=summary,verified_original_callback_equivalence_cases=64,
                bit4_counterfactual_distinctions=len(matched),
                total_gated_cases=sum(len(r) for r in gate.values()),
                total_writer_cases=sum(len(r) for r in writers.values()),
                native_original_steps=sum(x["original_gate_instructions"]+x["writer_original_instructions"] for x in summary.values()),
                hardware_retested=False,physical_reconnect_proven=False,
                scope="historical diagnostic byte only; xdata2 and software flag07 expressly independently seeded; original W2 code-local branches, no host event or physical production window")
def main():
    p=argparse.ArgumentParser()
    p.add_argument("archive",type=Path);p.add_argument("bench_json",type=Path)
    p.add_argument("--wrong-source-bit-oracle",action="store_true")
    p.add_argument("--wrong-counterfactual-oracle",action="store_true")
    a=p.parse_args()
    observed,bench=load_historical(a.bench_json)
    if a.wrong_source_bit_oracle:
        assert not(observed&0x10),"wrong expected physical byte bit4 clear"
    image=parse(verify_baseline(a.archive))
    result=run(image,observed)
    if a.wrong_counterfactual_oracle:
        assert result["conditions"]["owner_byte"]["shadow_saves"]==result["conditions"]["bit4_cleared_counterfactual"]["shadow_saves"],"wrong no-bit4-branch-impact hypothesis"
    print(json.dumps(result,sort_keys=True,separators=(",",":")))
if __name__=="__main__":main()
