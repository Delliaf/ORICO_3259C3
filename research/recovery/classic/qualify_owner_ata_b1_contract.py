#!/usr/bin/env python3
"""CLASSIC 023 — original W2 B1 producer anchors and owner ATA/SCSI mismatch.

Read-only original-image checks; mutation-based expectations are a *specification*
for a future correction, NOT a test that any modified firmware works on silicon.
Do not use as a builder or flash utility.
"""
import argparse
import hashlib
import json
from pathlib import Path
import sys

BASELINE = "6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f"
OWNER_ATA_ROTATION = 5400
OWNER_ATA_TRIM = True
OWNER_SCSI_B1_ROTATION = 1

ANCHORS = {
    # Two identical CODE copies at SPI offsets 0x10000 and 0x30000.
    0x20AD: "6008",  # stock JE/JZ from TRIM-dependent classification
    0x20B7: "e540",  # stock logical index, not physical port selection
    0x20D2: "904c02", # stock RPM cache second pair read
    0x20DA: "904c00", # stock RPM cache first pair read
}
WORD217_CASES = (0, 1, 2, 0x0400, 0x0401, 5400, 7200, 0xFFFE, 0xFFFF)

def allowed_nominal_media_rotation(word217: int) -> bool:
    # Descriptor semantics: 0 not reported, 1 nonrotating, 0x401..0xFFFE RPM.
    # Invalid or reserved values are NOT evidence of a concrete HDD speed.
    return word217 in (0, 1) or 0x0401 <= word217 <= 0xFFFE

def vpd_nominal_rotation_bytes(word217: int) -> str | None:
    if not allowed_nominal_media_rotation(word217):
        return None
    return word217.to_bytes(2, "big").hex()

def check(original: bytes) -> dict:
    assert len(original) == 524288
    digest = hashlib.sha256(original).hexdigest()
    assert digest == BASELINE, "wrong or altered stock image"
    code_views = []
    for bank, base in ((0, 0x10000), (1, 0x30000)):
        observed = {}
        for pc, expected_hex in ANCHORS.items():
            n = len(bytes.fromhex(expected_hex))
            raw = original[base + pc:base + pc + n].hex()
            assert raw == expected_hex, f"stock CODE mismatch at W2 bank{bank} PC{pc:04X}"
            observed[f"0x{pc:04X}"] = raw
        code_views.append({"bank": bank, "original_anchor_bytes": observed})
    assert OWNER_ATA_ROTATION == 0x1518
    assert OWNER_ATA_TRIM
    assert OWNER_SCSI_B1_ROTATION == 1
    assert vpd_nominal_rotation_bytes(OWNER_ATA_ROTATION) == "1518"
    assert vpd_nominal_rotation_bytes(OWNER_SCSI_B1_ROTATION) == "0001"

    cases = []
    for word in WORD217_CASES:
        for trim in (False, True):
            interpreted = vpd_nominal_rotation_bytes(word)
            # TRIM may be enabled for rotating media. Do not infer SSD from it.
            if word == OWNER_ATA_ROTATION:
                assert interpreted == "1518"  # independent of TRIM
            if word in (2, 0x0400, 0xFFFF):
                assert interpreted is None
            cases.append({"ata_word217": f"0x{word:04X}", "ata_trim_available": trim,
                          "valid_rotation_encoding_or_special": interpreted})
    assert len(cases) == 18

    return {
      "schema": "classic.ata-b1-owner-crosslayer.v1",
      "source": "sanitized owner supplied smartctl -i -d sat /dev/pd1 + actual sg_raw VPD B1",
      "source_is_real_hardware": True,
      "model_family": "Western Digital Red (SMR)",
      "disk_model": "WDC WD40EFAX-68JH4N1",
      "physical_hdd_bytes": 4000787030016,
      "owner_ata_nominal_rotation_rpm": OWNER_ATA_ROTATION,
      "owner_ata_trim_available": OWNER_ATA_TRIM,
      "owner_existing_scsivpd_b1_nominal_rotation": "0x0001",
      "owner_expected_scsi_nominal_rotation_bytes": "1518",
      "reported_vs_expected_equal": False,
      "actual_ata_identify_word217_bytes_dump_received": False,
      "actual_unmodified_w2_code": code_views,
      "hypothetical_validity_oracle_cases": cases,
      "test_cases": len(cases),
      "stock_code_anchors_verified": 2 * len(ANCHORS),
      "candidate_firmware_executed": False,
      "candidate_producer_implemented": False,
      "original_per_bay_rpm_cache_producer_verified": False,
      "driver_windows_media_type_after_candidate": None,
      "firmware_exported": False,
      "flashed_device": False,
      "limits": [
        "smartctl reports ATA rotation rate; raw ATA IDENTIFY 512-byte words were not captured in this user output",
        "original PC20AD/20B7/20D2/20DA anchors show branch and consumers, not producer of valid per-physical-port cached word217",
        "18 synthetic semantic oracle cases test specification, not original firmware execution",
        "do not hardcode 5400RPM globally: validate actual selected and freshly accepted ATA Word217 and per-LUN ownership",
        "real Windows HDD classification after candidate and independent physical restore gates remain unproven"
      ],
    }

def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("original_zip",type=Path)
    p.add_argument("--builder-root",required=True,type=Path)
    args=p.parse_args()
    sys.path.insert(0,str(args.builder_root/"patches"))
    import builder
    original=builder.load(args.original_zip)
    report=check(original)
    print(json.dumps(report,indent=2,sort_keys=True))
if __name__=="__main__":
    main()
