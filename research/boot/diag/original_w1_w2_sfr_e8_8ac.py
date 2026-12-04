"""DIAG 8ac: exact W1/W2 original-code SFR E8 opcode SITE inventory.

Raw literal instruction patterns are NOT a decoded alias-complete CFG, and
W1 code views differ (44540/10236) unlike identical W2 dual views.
Negative claims about indirect/direct aliases, ROM, SFR paging and silicon
hardware are expressly forbidden.
"""
import argparse,json,sys
from pathlib import Path
from emulator.tools.w2_bab8 import BASELINE,verify_baseline
from emulator.memory.spi import parse
PATS={
 "read-E8-to-direct":bytes.fromhex("85 e8"),
 "write-direct-to-E8-6E":bytes.fromhex("85 6e e8"),
 "write-direct-to-E8-6F":bytes.fromhex("85 6f e8"),
 "write-immediate-E8":bytes.fromhex("75 e8"),
 "read-E8-to-ACC":bytes.fromhex("e5 e8"),
 "write-ACC-to-E8":bytes.fromhex("f5 e8"),
 "ORL-E8-imm":bytes.fromhex("43 e8"),
 "ANL-E8-imm":bytes.fromhex("53 e8"),
 "XRL-E8-imm":bytes.fromhex("63 e8"),
 "INC-E8":bytes.fromhex("05 e8"),
 "DEC-E8":bytes.fromhex("15 e8")
}
def sites(a,p):
 out=[];k=0
 while True:
  k=a.find(p,k)
  if k<0:return [f"{i:04x}" for i in out]
  out.append(k);k+=1
def compare(im):
 entries={}
 for window in (1,2):
  for bank in (0,1):
   a=im.code(bank,window)
   refs={label:sites(a,p) for label,p in PATS.items()}
   key=f"W{window}-bank{bank}"
   entries[key]=dict(code_length=len(a),byte_view_sha256=__import__('hashlib').sha256(a).hexdigest(),
                     exact_opcode_byte_substrings=refs)
 assert entries["W1-bank0"]["code_length"]==44540 and entries["W1-bank1"]["code_length"]==10236
 assert entries["W2-bank0"]["code_length"]==entries["W2-bank1"]["code_length"]==65520
 assert entries["W2-bank0"]["byte_view_sha256"]==entries["W2-bank1"]["byte_view_sha256"]
 assert entries["W1-bank0"]["byte_view_sha256"]!=entries["W1-bank1"]["byte_view_sha256"]
 expected={
 "read-E8-to-direct":["d4ac","d4c0"],"write-direct-to-E8-6E":["d71e"],"write-direct-to-E8-6F":["d72f"],
 "write-immediate-E8":["0031","a968","d4df","dc55"]}
 for label,addresses in expected.items():
  for bank in (0,1):
   assert entries[f"W2-bank{bank}"]["exact_opcode_byte_substrings"][label]==addresses,(bank,label)
 # Exact raw W1-bank0 substring 43 E8 at 6300 is embedded inside
 # preceding original 62FF MOV direct43,#E8 (75 43 E8), not opcode ORL E8.
 assert im.code(0,1)[0x62ff:0x6302]==bytes.fromhex("75 43 e8")
 assert entries["W1-bank0"]["exact_opcode_byte_substrings"]["ORL-E8-imm"]==["6300"]
 for bank in (0,1):
  assert all(not entries[f"W1-bank{bank}"]["exact_opcode_byte_substrings"][label]
             for label in PATS if not (bank==0 and label=="ORL-E8-imm"))
  assert all(not entries[f"W2-bank{bank}"]["exact_opcode_byte_substrings"][label]
             for label in PATS if label not in expected)
 if "--wrong-W1-literal-E8-oracle" in sys.argv[2:]:
  assert not entries["W1-bank0"]["exact_opcode_byte_substrings"]["ORL-E8-imm"], "incorrect missing W1 raw false positive"
 if "--wrong-W1-decode-oracle" in sys.argv[2:]:
  assert im.code(0,1)[0x62ff]==0x43, "incorrect ORL opcode begins at 62FF"
 if "--wrong-W2-opcode-oracle" in sys.argv[2:]:
  assert entries["W2-bank0"]["exact_opcode_byte_substrings"]["write-immediate-E8"]==["0031","a968","dc55"],"incorrect missing D4DF direct immediate"
 return dict(baseline=BASELINE,original_image_views=entries,hardware_validated=False,
  scope="EXACT RAW opcode-byte-pattern census W1/W2; W1-bank0 false ORL E8 substring at6300 lies inside original 62FF MOV direct43,#E8. NOT decoded alias-complete, ROM/SFR paging/dynamic computed access nor silicon E8 proof")
if __name__=="__main__":
 p=argparse.ArgumentParser();p.add_argument("archive",type=Path)
 p.add_argument("--wrong-W1-literal-E8-oracle",action="store_true")
 p.add_argument("--wrong-W2-opcode-oracle",action="store_true")
 p.add_argument("--wrong-W1-decode-oracle",action="store_true")
 args=p.parse_args()
 print(json.dumps(compare(parse(verify_baseline(args.archive))),sort_keys=True,separators=(",",":")))
