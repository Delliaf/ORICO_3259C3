"""Offline Window1 block codec. No hardware I/O; no flash image assembly."""
import struct
SEED=0x52325032
POLY=0x04C11DB7
PERM=(6,21,13,25,8,17,10,4,27,23,19,0,16,2,14,11,5,22,28,7,18,3,20,29,12,26,9,31,15,24,30,1)
def advance(state):
    for _ in range(32):
        state=((state<<1)&0xffffffff)^(POLY if state&0x80000000 else 0)
    return state
def transform(data):
    if len(data)%4: raise ValueError("unaligned block")
    state=SEED
    out=bytearray()
    for (word,) in struct.iter_unpack("<I",data):
        mask=sum(((state>>i)&1)<<j for i,j in enumerate(PERM))
        out.extend(struct.pack("<I",word^mask))
        state=advance(state)
    return bytes(out)
def inner_checksum(payload):
    if len(payload)%4: raise ValueError("unaligned payload")
    state=SEED
    for (word,) in struct.iter_unpack("<I",payload):
        state=advance(state^word)
    return state
def verify_inner(decoded):
    return len(decoded)>=4 and len(decoded)%4==0 and inner_checksum(decoded[:-4])==int.from_bytes(decoded[-4:],"little")
