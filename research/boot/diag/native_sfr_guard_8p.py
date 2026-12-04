"""DIAG.8p negative controls: exact-site guard must not become generic SFR access.

Modified bytes exist ONLY as disposable in-memory counterexamples, never as a
firmware output. Original archive is validated before source extraction.
"""
import json,sys
from pathlib import Path
from emulator.tools.w2_bab8 import verify_baseline
from emulator.memory.spi import parse
from emulator.runner import CpuSession

def run(path):
    im=parse(verify_baseline(path))
    original=im.code(0,2)
    sites=((0xdd2c,0x8d,0xf9),(0xddcb,0x8d,0xf2),(0x0031,0xe8,0x03))
    passed=0
    for pc,addr,literal in sites:
        assert original[pc:pc+3]==bytes((0x75,addr,literal)),hex(pc)
        for profile,alter,expected in (("w2-return",False,"ok"),("w2-return",True,"unmodeled-sfr"),("w2",False,"unmodeled-sfr")):
            code=bytearray(original)
            if alter:code[pc+2]=literal ^ 1
            with CpuSession(bytes(code),pc,ie_map=(),startup_latches=profile) as c:
                before=c.snapshot()
                out=c.step()
                assert out["reason"]==expected,(hex(pc),profile,alter,out)
                if expected=="ok":
                    assert c.state()["sfr"][addr-128]==literal and c.pc==pc+3
                else:
                    assert out["space"]=="sfr" and out["address"]==addr and out["write"] is True
                    assert c.snapshot()==before
                passed+=1
    return {"site_guards":len(sites),"positive_steps":3,"negative_steps":6,"total":passed,
            "original_firmware_changed":False,"physical_semantics":False}
if __name__=="__main__":
    print(json.dumps(run(Path(sys.argv[1])),sort_keys=True,separators=(",",":")))
