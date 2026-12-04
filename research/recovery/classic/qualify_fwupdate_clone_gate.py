#!/usr/bin/env python3
"""Read-only, firmware/host-tool-specific CLONE-mode reject-gate check.

No executable invocation, USB activity, device access, bin mutation or flash.
Owner original and candidate SHA256 are pinned. Uses 1.19.17.6 EXE/DLL bytes.
This checks only the *known specific* CLONE classification gate, NOT
full firmware-file acceptance, installation safety, recovery or Windows HDD.
"""
from pathlib import Path
import argparse,hashlib,json,zipfile

SHA_ORIG = "6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f"
SHA_EXP  = "e46835f9dbc0776f5f86a9dc5b039014429ac87c1c6c9bdc891a36f799a43bf9"
SHA_ZIP  = "000d8bc3d8299a3a9569e6b1f25a16d632494646680819492ece6e09d3227c4b"
SHA_EXE  = "1b35ac4362b83debc7892702ca3183264811248a04d774d21c0680de7e51bfd6"
SHA_DLL  = "667b4c24788f397b354bfc6b51dd78a65b39033f3003392962cbdf9e4f3f40d3"

def sha(blob):
    return hashlib.sha256(blob).hexdigest()

def from_backup(path):
    with zipfile.ZipFile(path) as z:
        originals = [x for x in z.namelist() if x.endswith("/orico_spi_1.bin")]
        assert len(originals) == 1
        data = z.read(originals[0])
    assert len(data) == 524288 and sha(data) == SHA_ORIG
    return data

def extract_tools(path):
    b = path.read_bytes()
    assert sha(b) == SHA_ZIP
    with zipfile.ZipFile(path) as z:
        assert z.testzip() is None
        def get(name):
            found=[x for x in z.namelist() if x.rsplit("/",1)[-1]==name]
            assert len(found)==1
            return z.read(found[0])
        exe=get("FwUpdateTool_v1_19_17_6.exe")
        dll=get("JMFWUpdateDll.dll")
        ini=get("FwUpdateTool.ini")
    assert sha(exe)==SHA_EXE and sha(dll)==SHA_DLL
    assert b"[Clone Product Setting]" in ini and b"CloneProduct=0" in ini
    assert b"JM_SetCloneProduct" in exe and b"JM_56x_Clone_FWUpdateProgramming" in exe
    assert b"Error: The selected firmware file appears to be CLONE product firmware." in dll
    assert b"Error: The selected firmware file doesn't appear to be CLONE product firmware." in dll
    # Verified by the disassembly of this exact DLL. Known .text code bytes:
    # at VA10011EBE: CMP ECX,EDX; JE pass, else error (normal path).
    # at VA100140D4: CMP EAX,ECX; JNE pass, else error (CLONE path).
    def code(va,n):
        return dll[0x400+(va-0x10001000):0x400+(va-0x10001000)+n]
    assert code(0x10011ebe,4)==bytes.fromhex("3b ca 74 19")
    assert code(0x100140d4,4)==bytes.fromhex("3b c1 75 70")
    return exe,dll,ini

def one(label,blob):
    assert len(blob)==524288
    a=int.from_bytes(blob[0x1FFFC:0x20000],"big")
    b=int.from_bytes(blob[0x3FFFC:0x40000],"big")
    # Only the single identified guard. Other firmware validations can still fail.
    return dict(name=label,full_spi_bytes=len(blob),
                fw0_footer=f"0x{a:08X}",fw1_footer=f"0x{b:08X}",
                footers_differ=a!=b,
                normal_updater_specific_clone_reject=a!=b,
                clone_updater_specific_clone_reject=a==b)

def verify(stock,exp,tools):
    _,_,ini=extract_tools(tools)
    assert sha(stock)==SHA_ORIG and sha(exp)==SHA_EXP
    assert stock[:0x200] == exp[:0x200]  # project/chip identifiers untouched
    assert stock[0x200:0x208] == exp[0x200:0x208]
    assert stock[0x20000:0x20208] == exp[0x20000:0x20208]
    orig=one("actual_original_512KiB",stock)
    candidate=one("EXP01_F01F02_512KiB",exp)
    assert orig["normal_updater_specific_clone_reject"]
    assert candidate["normal_updater_specific_clone_reject"]
    assert not orig["clone_updater_specific_clone_reject"]
    assert not candidate["clone_updater_specific_clone_reject"]
    return dict(
        schema="orico.classic.hostfw.clone_gate.v1",
        updater_version="FwUpdateTool_v1_19_17_6",
        checked_updater_zip_sha256=SHA_ZIP,
        checked_exe_sha256=SHA_EXE, checked_dll_sha256=SHA_DLL,
        ini_original_clone_product=0,
        ini_option_to_select_clone_product=1,
        original_project_header_hex=stock[:24].hex(),
        image_profiles=[orig,candidate],
        direct_host_tool_offline_evidence={
            "normal_guard_unequal_CRC_rejected_va":"0x10011EBE..0x10011ED6",
            "clone_guard_equal_CRC_rejected_va":"0x100140D4..0x1001410C",
            "host_ini_clone_flag_export":"JM_SetCloneProduct",
            "clone_updater_export":"JM_56x_Clone_FWUpdateProgramming",
        },
        limitations=[
            "Only this one specific CRC equality/inequality guard was statically checked; no Windows GUI execution or actual flash",
            "The original source image is a 512KiB full SPI dump, not a proven vendor USB-updater package",
            "Switching INI CloneProduct from 0 to 1 is a host-tool mode selection, not guaranteed final binary acceptance or board compatibility",
            "Never modify either footer to trick normal update path; the two footer words differ in authentic original too",
            "Correct Windows HDD requires real 5400RPM B1=0x1518, not merely F01/F02 unknown=0x0000",
            "No owner HDD or bridge firmware was written during analysis",
        ],
    )

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--original-owner-zip",type=Path,required=True)
    p.add_argument("--experiment-bin",type=Path,required=True)
    p.add_argument("--updater-zip",type=Path,required=True)
    a=p.parse_args()
    stock=from_backup(a.original_owner_zip)
    exp=a.experiment_bin.read_bytes()
    result=verify(stock,exp,a.updater_zip)
    print(json.dumps(result,sort_keys=True,indent=2))
if __name__=="__main__":
    main()
