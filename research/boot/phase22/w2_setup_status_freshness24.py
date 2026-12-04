#!/usr/bin/env python3
"""W01 Phase24AA: source-composed DD9A/B8D0 response readiness/freshness model.
Synthetic XDATA and response timing only. NOT original native or physical hardware.
"""
import ctypes as C
import hashlib
import json
import pathlib
import subprocess
import tempfile

BASE=pathlib.Path(__file__).parent
SOURCE=BASE/"jm_w2_identify_setup23.c"
BLOB="4415c0ea4d334f5ec2c6da91a2e76e8b4abe7d87"
assert subprocess.check_output(["git","hash-object",str(SOURCE)],text=True).strip()==BLOB
ORIG=SOURCE.read_text()
BRIDGE="""
#include <stdint.h>
#include <string.h>
static uint8_t xram[65536];
uint8_t jm_xread(uint16_t a){return xram[a];}
void jm_xwrite(uint16_t a,uint8_t v){xram[a]=v;}
void fixture_reset(void){memset(xram,0,sizeof(xram));}
void fixture_set(uint16_t a,uint8_t v){xram[a]=v;}
uint8_t fixture_get(uint16_t a){return xram[a];}
"""
MUTANTS={
 "wrong_readiness_bit5":("if(R(0x7098)&1){","if(R(0x7098)&0x20){"),
 "wrong_status_mask":("(R(0x343a)&0xe1)==0x40","(R(0x343a)&0xc0)==0x40"),
 "wrong_owner_source":("W(0x343c,R(0x6312));","W(0x343c,R(0x6313));"),
 "short_reply_copy":("for(i=0;i<16;i++){uint8_t v=R(0x6300+i);","for(i=0;i<12;i++){uint8_t v=R(0x6300+i);"),
}

def scenarios(source,dir):
    (dir/"source.c").write_text(source)
    (dir/"bridge.c").write_text(BRIDGE)
    subprocess.run(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror",
        "-fPIC","-shared",str(dir/"source.c"),str(dir/"bridge.c"),"-o",str(dir/"unit.so")],
        check=True,capture_output=True)
    lib=C.CDLL(str(dir/"unit.so"))
    lib.fixture_set.argtypes=[C.c_uint16,C.c_uint8]
    lib.fixture_get.argtypes=[C.c_uint16];lib.fixture_get.restype=C.c_uint8
    lib.jm_setup_submit.argtypes=[];lib.jm_setup_submit.restype=C.c_uint16
    lib.jm_setup_poll.argtypes=[];lib.jm_setup_poll.restype=C.c_uint16
    for func in ["fixture_reset"]:
        getattr(lib,func).argtypes=[]
    put=lib.fixture_set; get=lib.fixture_get
    def putbytes(addr,val):
        for i,b in enumerate(val):put(addr+i,b)
    def take(addr,n):
        return bytes(get(addr+i) for i in range(n))
    taskfile=bytes(range(0x21,0x2d))
    def submit(status,guard,timer,owner=5,other=None):
        lib.fixture_reset()
        putbytes(0x342c,taskfile)
        putbytes(0x630c,bytes([0xa3,0xb4,status,0xc5]))
        put(0x3513,owner)
        put(0x7098,guard)
        put(0x7e2d,timer)
        put(0x3414,0x02)
        assert lib.jm_setup_submit()==0xb8d0
        assert take(0x6300,12)==taskfile
        assert take(0x630c,4)==bytes([0xa3,0xb4,status,0xc5])
        assert take(0x6310,4)==bytes((8,0,owner,0x27))
        if other is not None:
            putbytes(0x6300,other)
        return lib.jm_setup_poll()
    result=[]

    # No peripheral update; bit0 says ready; stale old status0x40 accepted.
    cb=submit(0x40,1,5)
    assert cb==0xd883,"stale-status accepted by masked original B8D0 test"
    assert get(0x343a)==0x40 and get(0x343c)==5
    assert take(0x342c,16)==taskfile+bytes([0xa3,0xb4,0x40,0xc5])
    assert take(0x6300,19)==bytes(19) and get(0x6313)==0x27
    assert get(0x3414)==0x02
    result.append({"case":"synthetic_ready_with_stale_good_status","callback":"D883",
                   "status_source":"XDATA630E", "status":64,"owner":5})
    # Duplicate artificial callback with the readiness bit still high sees
    # already-cleared status and becomes a failure, not a second success.
    cb=lib.jm_setup_poll()
    assert cb==0xcbad and get(0x343a)==0 and get(0x343c)==0
    assert get(0x3414)==0x42
    result.append({"case":"duplicate_poll_after_clear","callback":"CBAD",
                   "error_3414":0x42,"owner":0})

    # A previous response with bad status0x41 fails the E1 masked check.
    cb=submit(0x41,1,5)
    assert cb==0xcbad and get(0x343a)==0x41 and get(0x343c)==5
    assert get(0x3414)==0x42
    result.append({"case":"synthetic_ready_with_stale_bad_status",
                   "callback":"CBAD","status":65})

    # 7098 bit5 alone cannot satisfy this B8D0 path, unlike B71C.
    cb=submit(0x40,0x20,5)
    assert cb==0xb8d0 and take(0x6300,12)==taskfile
    assert get(0x343c)==0 and get(0x3414)==0x02
    result.append({"case":"bit5_only_does_not_complete_setup",
                   "callback":"B8D0"})
    cb=submit(0x40,0,0)
    assert cb==0xcbad and get(0x3414)==0x22
    result.append({"case":"not_ready_timer_expired","callback":"CBAD",
                   "error_3414":0x22})

    # Positive control: a fully supplied fresh response also succeeds.
    response=bytes(range(0xe0,0xf0))
    response=bytearray(response)
    response[14]=0x40
    cb=submit(0x00,1,5,owner=6,other=response)
    assert cb==0xd883 and take(0x342c,16)==response
    assert get(0x343a)==0x40 and get(0x343c)==6
    result.append({"case":"fully_supplied_response_fixture",
                   "callback":"D883","reply":bytes(response).hex(),"owner":6})
    return result

with tempfile.TemporaryDirectory(prefix="w01_24aa_") as tmp:
    root=pathlib.Path(tmp)
    positive=scenarios(ORIG,root)
    rejected=[]
    for name,(from_,to_) in MUTANTS.items():
        assert ORIG.count(from_)==1,name
        dest=root/name
        dest.mkdir()
        try:
            scenarios(ORIG.replace(from_,to_),dest)
        except AssertionError as e:
            rejected.append({"name":name,"rejected":True,"failure":str(e)})
        else:
            raise AssertionError("incorrect mutation passed "+name)
assert len(positive)==6 and len(rejected)==4
report={
 "phase":"24AA",
 "level":"reconstructed_source_composition_only",
 "original_equivalent_unit_blob":BLOB,
 "parent_evidence":"Phase23J3F original-generated W2 comparison; no new native original execution",
 "case_count":len(positive),"cases":positive,
 "mutants_rejected":rejected,
 "physical_status_provenance":"UNPROVEN",
 "limits":"Synthetic bit0 and stale status were supplied by test. No evidence that physical ready is stale, repeated callbacks occur or DMA omits response/status; this cannot establish a stock firmware defect or a deployable fix.",
}
print(json.dumps(report,indent=2,sort_keys=True))
