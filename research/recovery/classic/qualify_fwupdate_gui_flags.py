#!/usr/bin/env python3
"""Offline verification of actual JMicron FWUpdateTool 1.19.17.6 GUI flags.

Checks the EXACT pinned vendor DLL by hash, x86 setter opcodes, and CLONE
worker code references. Does not execute a vendor EXE, connect USB, write
flash, alter a firmware image or approve installation.
"""
import argparse
import hashlib
import json
from pathlib import Path

DLL_SHA = "667b4c24788f397b354bfc6b51dd78a65b39033f3003392962cbdf9e4f3f40d3"
EXE_SHA = "1b35ac4362b83debc7892702ca3183264811248a04d774d21c0680de7e51bfd6"

# Evidence anchored to owner-retained matching vendor binaries.
SETTERS = {
    "Include NVRAM": ("JM_SetJMNVRamchk",0x10004330,0x1004360C),
    "Setting ProductSN(In-Code)": ("JM_SetPrdSNchk",0x10004400,0x1009A910),
    "Control Two Flashes": ("JM_SetWriteTwoFlashChk",0x100043F0,0x1009A5FF),
    "Erase All Flash Only": ("JM_SetEraseOnlyCheck",0x10004410,0x1009A911),
    "CloneProduct (INI)": ("JM_SetCloneProduct",0x10004740,0x1009A912),
}

def dll_at(data: bytes,va: int,n: int):
    # This pinned DLL has .text RVA 0x1000, raw offset 0x400.
    raw=0x400+(va-0x10001000)
    assert raw>=0 and raw+n<=len(data)
    return data[raw:raw+n]

def check(exe: bytes,dll: bytes):
    assert hashlib.sha256(dll).hexdigest()==DLL_SHA
    assert hashlib.sha256(exe).hexdigest()==EXE_SHA
    record=[]
    for label,(export,va,global_va) in SETTERS.items():
        # mov al,[esp+4]; mov [global],al; mov eax,1; ret
        expected=bytes.fromhex("8a442404a2")+global_va.to_bytes(4,"little")+bytes.fromhex("b801000000c3")
        assert dll_at(dll,va,len(expected))==expected,(label,hex(va))
        assert export.encode() in exe,export
        record.append({"gui_label":label,"named_export":export,
                       "setter_va":f"0x{va:08X}",
                       "assigned_host_global_va":f"0x{global_va:08X}",
                       "verified_opcode":"MOV AL,[ESP+4]; MOV [global],AL; MOV EAX,1; RET",
                       "flash_writes_performed":False})
    # Clone worker reads NVRAM option and write-two-flashes option.
    assert dll_at(dll,0x1001400B,7)==bytes.fromhex("803d0c36041001")
    assert dll_at(dll,0x100141FF,7)==bytes.fromhex("803dffa5091000")
    # The update worker obtains file size and compares ceil(bytes/1024)
    # with a target-dependent capacity value. The latter is not known
    # from screenshot's truncated 'Flash Type' string.
    assert dll_at(dll,0x10013F54,3)==bytes.fromhex("53e886")
    assert dll_at(dll,0x10013F74,9)==bytes.fromhex("c1ea0a83c4043bd076")
    assert dll_at(dll,0x10013F8C,7)==bytes.fromhex("3d0001000076eb")
    # 512 KiB input always requires capacity value >= 512 if that branch runs.
    image_size=524288
    units=((image_size+255)&~255)>>10
    assert units==512
    return {
      "schema":"classic.hostfw.gui.119176.flags.readonly.v1",
      "verified_tool":"FwUpdateTool_v1_19_17_6",
      "gui_flag_setters":record,
      "clone_worker_nvr_flag_read_va":"0x1001400B",
      "clone_worker_two_flash_flag_read_va":"0x100141FF",
      "clone_worker_file_size_bound_va":"0x10013F54..0x10013F93",
      "clone_worker_size_in_rounded_kib_for_512k_image":units,
      "actual_flash_capacity_from_screenshot_verified":False,
      "actual_nvram_preservation_when_flag_unchecked_verified":False,
      "owner_hardware_compatibility_verified":False,
      "vendor_code_executed":False,
      "usb_commands_sent":False,
      "firmware_flashed":False
    }

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--vendor-exe",type=Path,required=True)
    p.add_argument("--vendor-dll",type=Path,required=True)
    a=p.parse_args()
    print(json.dumps(check(a.vendor_exe.read_bytes(),a.vendor_dll.read_bytes()),indent=2,sort_keys=True))
if __name__=="__main__":
    main()
