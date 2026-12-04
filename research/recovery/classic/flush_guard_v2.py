#!/usr/bin/env python3
"""F05 detached v2 hypothesis: conservative failure on changed selector.
No physical placement or owner/generation proof; never emits firmware.
"""
import flush_guard_prototype as v1

# Foreground identity is assumed stable by this test, NOT established by the guard.
# Retain a prior classified error only with a bounded nonzero sense index.
PROGRAM = v1.PROGRAM.replace('MOV DPTR,#0x3513\nMOVX A,@DPTR\nXRL A,0x43\nJNZ finish\n','').replace('scoped:\nMOV A,R7\nJNZ latch\n','scoped:\nMOV A,R7\nJNZ latch\nMOV DPTR,#0x3513\nMOVX A,@DPTR\nXRL A,0x43\nJNZ mismatch\n').replace('JZ finish\nMOV R7,#0x01','JZ finish\nmismatch:\nMOV R7,#0x01').replace('latch:\nMOV A,0x42\nJNZ finish\nMOV R7,#0x26\nLCALL 0xCCAC','''latch:
MOV A,0x42
JZ fallback
MOV A,#0x88
ADD A,0x40
MOV 0x82,A
CLR A
ADDC A,#0x34
MOV 0x83,A
MOVX A,@DPTR
JZ fallback
MOV R7,A
CLR C
SUBB A,#0x41
JNC fallback
MOV A,R7
SJMP record
fallback:
MOV R7,#0x26
record:
LCALL 0xCCAC
MOV R7,#0x01''')

def overlay(root, original, source, destination):
    old = v1.PROGRAM
    try:
        v1.PROGRAM = PROGRAM
        return v1.overlay(root, original, source, destination)
    finally:
        v1.PROGRAM = old

if __name__ == '__main__':
    import argparse, json, pathlib
    p = argparse.ArgumentParser(description=__doc__)
    for arg in ('backup','root','harness'): p.add_argument(arg,type=pathlib.Path)
    a=p.parse_args()
    v1.PROGRAM=PROGRAM
    print(json.dumps(v1.run(a.backup,a.root,a.harness),indent=2,sort_keys=True))
