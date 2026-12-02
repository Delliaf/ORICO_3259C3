"""W05 actual staging / E8 boundaries / error cleanup, final profile."""
import hashlib
import json
import build as base
import parking

SOURCE="c1f7f2e84c1ac9394ff591b20658255f2e19a564"
EXPECTED={"staging_pairs":256,"strict_entry_trap_pairs":256,"response_copy_pairs":4096,
          "poll_wait_pairs":2048,"timeout_pairs":2048,"status_accepted_pairs":128,
          "status_error_pairs":1920,"cleanup_pairs":512,"instructions_both":2119168}
MUTATIONS=(("wrong-flush",0xd34f,"74ea","74e7"),("ignore-timeout",0xb8f7,"700d","800d"),
           ("accept-all-status",0xb8de,"54e1","7440"),("wrong-error-cleanup",0xcbc4,"54df","54ff"))

def gate(raw,packed,manifest,source,core,td):
    data=source.read_bytes()
    base.require(hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()==SOURCE,
                 "W05 taskfile source mismatch")
    src=td/"test-taskfile.c";src.write_bytes(data)
    exe=td/"test-taskfile";old=td/"original.bin";new=td/"candidate.bin"
    base.run(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic",
              "-I",core,core/"cpu.c",src,"-o",exe],td)
    first=parking.execute(exe,old,new,td);second=parking.execute(exe,old,new,td)
    base.require(first.returncode==second.returncode==0 and first.stdout==second.stdout,
                 "W05 taskfile regression/replay failed")
    result=json.loads(first.stdout)
    base.require(result==EXPECTED and all(type(v) is int for v in result.values()),"W05 taskfile counts")
    rejected=[]
    for name,o,a,b in MUTATIONS:
        m={**manifest,"id":"negative-"+name,"edits":[*manifest["edits"],
            {"finding":"F07","window":"W2","bank":"both","offset":hex(o),"expected":a,"replacement":b}]}
        bad,report=base.packer.build(raw,m)
        base.require(report["configuration_preserved"] and not report["release_approved"],"negative structure")
        badpath=td/"taskfile-negative.bin";badpath.write_bytes(bad)
        p=parking.execute(exe,old,badpath,td)
        base.require(p.returncode!=0 and ("Assertion" in p.stderr or "unexpected trap" in p.stderr),
                     "W05 taskfile oracle missed "+name)
        badpath.unlink();rejected.append(name)
    return {**result,"pairs":11264,"negative_controls_rejected":rejected,
            "repeat_reports_identical":True,"e8_semantics_proven":False,
            "physical_recovery_proven":False,"hardware_validated":False}
