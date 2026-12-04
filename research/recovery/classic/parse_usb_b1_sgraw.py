#!/usr/bin/env python3
"""Parse the read-only Windows sg_raw INQUIRY EVPD B1 hex dump.

Rejects failed SCSI, wrong page, missing offsets, and malformed bytes.
A 36-byte partial transfer can prove the fixed 4-5 nominal rotation field
but cannot attest the entire 64-byte 0x3c B1 page.
No SCSI device access, disk writes, firmware build, or network activity.
"""
from __future__ import annotations
import argparse
import json
import re
from pathlib import Path

LINE = re.compile(r"^\s*([a-fA-F0-9]{2,4})\s{2,}(.+?)\s*$")
BYTE = re.compile(r"^[A-Fa-f0-9]{2}$")

def decode(text: str) -> dict:
    if "SCSI Status: Good" not in text:
        raise ValueError("SCSI GOOD is required")
    header = re.search(r"Received\s+(\d+)\s+bytes\s+of\s+data:", text)
    if header is None:
        raise ValueError("sg_raw receive count is missing")
    declared = int(header.group(1))
    if not 6 <= declared <= 4096:
        raise ValueError("invalid returned length")
    captured = bytearray()
    for line in text.splitlines():
        match = LINE.match(line)
        if not match:
            continue
        address = int(match.group(1), 16)
        payload = re.split(r"\s{4,}", match.group(2).strip(), 1)[0].split()
        if not payload or any(not BYTE.fullmatch(value) for value in payload):
            raise ValueError("corrupt hex line")
        if address != len(captured):
            raise ValueError(f"gap, duplicate or wrong offset at {address:04x}")
        captured.extend(int(value, 16) for value in payload)
    if len(captured) != declared:
        raise ValueError(f"captured {len(captured)} does not match header {declared}")
    if captured[0] & 0x1f != 0 or captured[1] != 0xB1:
        raise ValueError("not a direct access block-device VPD B1 response")
    page_length = (captured[2] << 8) | captured[3]
    if page_length < 2:
        raise ValueError("B1 page too short for nominal rotation field")
    complete_length = page_length + 4
    if declared > complete_length:
        raise ValueError("more data than declared VPD B1 page")
    rotation = (captured[4] << 8) | captured[5]
    if rotation == 0:
        meaning = "not_reported"
    elif rotation == 1:
        meaning = "non_rotating_ssd"
    elif 0x0401 <= rotation <= 0xfffe:
        meaning = "nominal_rotating_hdd_rpm"
    else:
        meaning = "reserved_or_special"
    return {
        "scsi_status": "GOOD",
        "page_code": "0xB1",
        "received_bytes": declared,
        "advertised_page_length": page_length,
        "advertised_total_bytes": complete_length,
        "entire_page_received": declared == complete_length,
        "nominal_rotation_raw_be": f"0x{rotation:04X}",
        "nominal_rotation_code": meaning,
        "nominal_rpm": rotation if meaning == "nominal_rotating_hdd_rpm" else None,
        "can_prove_windows_media_type": False,
        "writes_performed": False,
    }

def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("sg_raw_log", type=Path)
    p.add_argument("--json", action="store_true")
    args = p.parse_args()
    result = decode(args.sg_raw_log.read_text(encoding="utf-8-sig"))
    print(json.dumps(result, indent=2, sort_keys=True))
if __name__ == "__main__":
    main()
