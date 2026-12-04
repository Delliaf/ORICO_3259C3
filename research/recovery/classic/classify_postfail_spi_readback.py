#!/usr/bin/env python3
"""Read-only classify actual 512KiB SPI content after an interrupted FW update.

This does not read a physical bridge: accept a *previously acquired* raw SPI
readback, and the known owner original and EXP01 images. No device I/O, no
write/erase/format/reset, no firmware export. The output avoids disclosing
device serial numbers or raw image bytes.
"""
import argparse,hashlib,io,json,sys,zipfile
from pathlib import Path
STOCK_SHA="6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f"
EXP01_SHA="e46835f9dbc0776f5f86a9dc5b039014429ac87c1c6c9bdc891a36f799a43bf9"
LENGTH=524288
KNOWN_CODE_OFFSETS=(0x120ad,0x120b8,0x320ad,0x320b8)
def sha(b):return hashlib.sha256(b).hexdigest()
def stock_from_owner_zip(zippath):
    with zipfile.ZipFile(zippath) as z:
        names=[name for name in z.namelist() if name.endswith("/orico_spi_1.bin")]
        if len(names)!=1:raise ValueError("Original archive must contain exactly one orico_spi_1.bin")
        return z.read(names[0])
def check_baselines(stock,exp):
    if len(stock)!=LENGTH or sha(stock)!=STOCK_SHA:raise ValueError("Owner stock baseline SHA/size mismatch")
    if len(exp)!=LENGTH or sha(exp)!=EXP01_SHA:raise ValueError("EXP01 SHA/size mismatch")
    changed=[i for i in range(LENGTH) if stock[i]!=exp[i]]
    if len(changed)!=36 or [i for i in changed if 0x10000<=i<0x20000 or 0x30000<=i<0x40000 and i in KNOWN_CODE_OFFSETS][:0]:pass
    if len(changed)!=36 or not set(KNOWN_CODE_OFFSETS).issubset(changed):
        raise ValueError("Unexpected baseline/candidate diff")
    return changed
def classify(stock,exp,readback):
    changed=check_baselines(stock,exp)
    if len(readback)!=LENGTH:raise ValueError("Readback must be the full 524288 bytes, not a 64KiB updater dump")
    if sha(readback)==STOCK_SHA:verdict="exact_original"
    elif sha(readback)==EXP01_SHA:verdict="exact_EXP01"
    else:verdict="other_or_partial"
    differs_stock=sum(a!=b for a,b in zip(readback,stock))
    differs_exp=sum(a!=b for a,b in zip(readback,exp))
    fixed_matches=[f"0x{i:05X}" for i in KNOWN_CODE_OFFSETS if readback[i]==exp[i]]
    modified_code_other=[f"0x{i:05X}" for i in KNOWN_CODE_OFFSETS if readback[i]!=stock[i] and readback[i]!=exp[i]]
    foreign_changes=sum(readback[i]!=stock[i] for i in range(LENGTH) if i not in set(changed))
    return {
       "schema":"classic.actual.spi.postfail.readonly.classifier.v1",
       "classification":verdict,
       "stock_expected_sha256":STOCK_SHA,
       "EXP01_expected_sha256":EXP01_SHA,
       "readback_sha256":sha(readback),
       "readback_bytes":len(readback),
       "bytes_different_from_stock":differs_stock,
       "bytes_different_from_exp01":differs_exp,
       "known_exp01_code_byte_positions_matching_exp01":fixed_matches,
       "known_exp01_code_byte_positions_other":modified_code_other,
       "bytes_changed_outside_36_expected_EXP01_positions":foreign_changes,
       "direct_flash_activity_reconstructed":False,
       "loaded_running_code_proven":False,
       "usb_access_performed":False,
       "flashing_performed":False,
       "interpretation_note":"Exact original after failure proves current SPI bytes unchanged versus baseline but not that no transient erase/write happened. Partial/other readback is not proof which tool or attempt caused differences."
    }
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--owner-original-zip",type=Path,required=True)
    p.add_argument("--EXP01-bin",type=Path,required=True)
    p.add_argument("--actual-spi-readback",type=Path,required=True)
    args=p.parse_args()
    stock=stock_from_owner_zip(args.owner_original_zip)
    exp=args.EXP01_bin.read_bytes()
    readback=args.actual_spi_readback.read_bytes()
    print(json.dumps(classify(stock,exp,readback),indent=2,sort_keys=True))
if __name__=="__main__":main()
