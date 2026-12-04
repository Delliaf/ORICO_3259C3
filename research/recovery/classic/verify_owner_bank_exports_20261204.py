#!/usr/bin/env python3
"""CLASSIC 032: prove both 64 KiB updater exports were already present in GitHub original.
Read-only inputs: original ZIP, fw(1).bin, after_test_flash.bin. Never flashes.
"""
import argparse,hashlib,io,json,struct,zipfile,zlib
from pathlib import Path
RAW_SHA="6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f"
ZIP_SHA="81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311"
FILES=[
 {"name":"after","bank":0,"sha":"225c72a1bef171d63de05213be557dd30dd3c6f8d6392076f0710fc220db0049","length":0xAE00,"inner":0xD5669434},
 {"name":"fw1","bank":1,"sha":"682aa3342dc512a4bd32d8bb0b4c67e5eadf23fe6b89f7ae515ba05f46ca6793","length":0x2800,"inner":0x570044AB}
]
MASK=(0x200,0x208,0x3FC)
POLY=0x04C11DB7
SEED=0x52325032
PERM=(6,21,13,25,8,17,10,4,27,23,19,0,16,2,14,11,5,22,28,7,18,3,20,29,12,26,9,31,15,24,30,1)
def sha(x):return hashlib.sha256(x).hexdigest()
def advance(v):
    for _ in range(32):v=((v<<1)&0xFFFFFFFF)^(POLY if v&0x80000000 else 0)
    return v
def decode(enc):
    st=SEED;out=bytearray()
    for (word,) in struct.iter_unpack("<I",enc):
        mask=sum(((st>>i)&1)<<j for i,j in enumerate(PERM))
        out.extend(struct.pack("<I",word^mask));st=advance(st)
    return bytes(out)
def checksum(data):
    st=SEED
    for (word,) in struct.iter_unpack("<I",data):st=advance(st^word)
    return st
def outer_crc(data):
    reversed_words=b"".join(data[i:i+4][::-1] for i in range(0,len(data),4))
    x=zlib.crc32(reversed_words,int(f'{0xFFFFFFFF:032b}'[::-1],2)^0xFFFFFFFF)^0xFFFFFFFF
    return int(f'{x:032b}'[::-1],2)
def run(original_zip,fw1,after):
    zbytes=Path(original_zip).read_bytes()
    assert sha(zbytes)==ZIP_SHA
    with zipfile.ZipFile(io.BytesIO(zbytes)) as z:
        one=[n for n in z.namelist() if n.endswith("/orico_spi_1.bin")]
        two=[n for n in z.namelist() if n.endswith("/orico_spi_2.bin")]
        assert len(one)==len(two)==1
        raw=z.read(one[0]);assert raw==z.read(two[0])
    assert len(raw)==524288 and sha(raw)==RAW_SHA
    actual={"fw1":Path(fw1).read_bytes(),"after":Path(after).read_bytes()}
    result=[]
    for spec in FILES:
        b=actual[spec["name"]];bank=spec["bank"];off=bank*0x20000
        assert len(b)==65536 and sha(b)==spec["sha"]
        source=raw[off:off+65536]
        assert len(source)==65536
        masked=bytearray(source)
        for pos in MASK:masked[pos:pos+4]=bytes(4)
        assert b==bytes(masked),f"64KiB bank {bank} bytewise mismatch"
        assert b[0x1000+spec["length"]:0xFFFC]==bytes(0xFFFC-0x1000-spec["length"])
        decoded=decode(b[0x1000:0x1000+spec["length"]])
        inner_stored=int.from_bytes(decoded[-4:],"little")
        assert inner_stored==checksum(decoded[:-4])==spec["inner"]
        assert outer_crc(b[0x400:0x7FC])==int.from_bytes(b[0x7FC:0x800],"big")
        assert outer_crc(b[0x1000:0xFFFC])==int.from_bytes(b[0xFFFC:0x10000],"big")
        result.append(dict(name=spec["name"],bank=bank,source_offset=f"0x{off:05X}",
                           uploaded_sha256=sha(b),unmasked_source_sha256=sha(source),
                           all_65536_bytes_match_after_only_12_masked_header_bytes=True,
                           decoded_W1_length=spec["length"],
                           decoded_W1_inner=f"{inner_stored:08X}",W1_outer_and_config_crc_valid=True,
                           exact_source_metadata=[dict(relative_offset=f"0x{p:04X}",raw=source[p:p+4].hex().upper(),export="00000000") for p in MASK]))
    old=actual["fw1"];new=actual["after"]
    boundaries=[(0,0x400,"common_header"),(0x400,0x7FC,"configuration"),(0x7FC,0x800,"config_crc"),
                (0x800,0x1000,"gap"),(0x1000,0x3800,"two_W1_programs"),
                (0x3800,0xBE00,"bank0_W1_extension"),(0xBE00,0xFFFC,"both_padding"),
                (0xFFFC,0x10000,"W1_outer_crc")]
    sections={name:sum(x!=y for x,y in zip(old[lo:hi],new[lo:hi])) for lo,hi,name in boundaries}
    assert sum(sections.values())==44348
    assert raw[0x10000:0x1FFFC]==raw[0x30000:0x3FFFC]
    return {"source_spi_sha256":sha(raw),"files":result,"interbank_changed_bytes":sections,"total_interbank_changed_bytes":44348,
           "identical_W2_copies_in_original":True,"W2_after_failure_measured":False,
           "device_write_occurred_during_analysis":False}
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--original-github-zip",type=Path,required=True)
    p.add_argument("--fw1",type=Path,required=True)
    p.add_argument("--after",type=Path,required=True)
    a=p.parse_args()
    print(json.dumps(run(a.original_github_zip,a.fw1,a.after),indent=2,sort_keys=True))
if __name__=="__main__":main()
