#!/usr/bin/env python3
"""Verify FW Update Utility 1.19.17.6's generic Programming Fail path.

Read-only offline static check of owner's exact pinned updater executable and
the bundled DLL.  Does not interact with the ORICO, simulate a flash, provide
firmware writes, inspect serial numbers, or infer current device health.
"""
from pathlib import Path
import argparse,hashlib,json

GUI_SHA = "1b35ac4362b83debc7892702ca3183264811248a04d774d21c0680de7e51bfd6"
DLL_SHA = "667b4c24788f397b354bfc6b51dd78a65b39033f3003392962cbdf9e4f3f40d3"

def check(exe: bytes, dll: bytes) -> dict:
    assert hashlib.sha256(exe).hexdigest() == GUI_SHA
    assert hashlib.sha256(dll).hexdigest() == DLL_SHA
    assert exe.count(b"Programming Fail!!") == 1
    assert exe.count(b"Programming Success!!") == 1
    # Owner-retained exact PE sections: .text VA 0x401000 raw offset 0x600;
    # .data VA 0x496000 raw offset 0x94A00.
    def code(va,n):
        return exe[0x600 + (va - 0x401000):0x600+(va-0x401000)+n]
    def data_va(raw):
        return 0x496000 + raw-0x94A00
    failure_raw=exe.index(b"Programming Fail!!")
    assert failure_raw==0x95468
    assert data_va(failure_raw)==0x496A68
    assert code(0x403D09,6)==bytes.fromhex("83 7D 80 00 74 76") # CMP local result, 0; JE failure
    assert code(0x403D8B,5)==bytes.fromhex("BA 68 6A 49 00") # MOV EDX,"Programming Fail!!"
    # Same failure branch is reachable after several conditional attempts to
    # invoke different DLL functions, not a single uniquely named failure code.
    for va,binary in [
        (0x403C50,"ff7584ff15c0ef4900"), # API call a
        (0x403C9B,"ff7584ff15c8ef4900"), # API call b
        (0x403CDF,"ff7584ff15d4ef4900"), # API call c
        (0x403D09,"837d80007476")]:
        assert code(va,len(bytes.fromhex(binary))) == bytes.fromhex(binary),(hex(va),binary)
    # The DLL's own diagnostic strings show multiple possible lower-level failure
    # sites; does not establish which site failed on owner's actual device.
    for marker in [
        b"Get Information from Flash",
        b"[FWUpdate] Write",
        b"FlashSectorErase",
        b"Programming exit(bFail=",
        b"Update End-User Firmware failed",
    ]:
        assert marker in dll,marker
    return {
        "schema":"classic.hostfw.119176.programming_fail.generic.v1",
        "gui_sha256":GUI_SHA,
        "dll_sha256":DLL_SHA,
        "gui_failure_text":"Programming Fail!!",
        "gui_failure_string_va":"0x00496A68",
        "gui_failure_branch_va":"0x00403D09",
        "failure_if_api_result_zero":True,
        "generic_failure_shared_by_multiple_possible_api_calls":True,
        "confirmed_original_image_corruption":False,
        "confirmed_any_flash_sector_was_modified":False,
        "confirmed_no_flash_sector_was_modified":False,
        "owner_device_state_after_failure_known":False,
        "software_live_execution_performed":False,
        "hardware_commands_sent":False,
        "firmware_flashed_by_analysis":False,
        "limitations":[
            "GUI generic Programming Fail!! is a zero API result, not a stage-specific write/erase/readback reason.",
            "DLL has multiple failure strings; without real low-level trace neither last SCSI sense code nor modified flash byte range can be inferred.",
            "Do not retry Run, erase, reset, change INI again, or power cycle simply to reproduce the error.",
            "Collect only read-only Windows PnP VID/PID presence and sg_scan mapping if device remains stable. No disk repair or force mount.",
        ]
    }

def main():
    a=argparse.ArgumentParser(description=__doc__)
    a.add_argument("--exe",required=True,type=Path)
    a.add_argument("--dll",required=True,type=Path)
    x=a.parse_args()
    print(json.dumps(check(x.exe.read_bytes(),x.dll.read_bytes()),indent=2,sort_keys=True))
if __name__=="__main__":
    main()
