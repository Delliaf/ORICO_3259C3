#!/usr/bin/env python3
"""W08 v2: baseline-specific offline reconstruction. No hardware I/O."""
import argparse
import json
from pathlib import Path
import re
import sys
import zipfile

import builder as legacy
import window1_codec as codec

SHA = legacy.SHA
W1 = ((0x1000, 0xae00), (0x21000, 0x2800))
W2 = (0x10000, 0x30000)
DECODED_SHA = (
    "5cfe657b2bc65d2153eed3d6ff3db9d42f1c007d4bd9b4f27f15cc6f6e5e19ea",
    "6a894a91c13ae9af8b8c569f0a9575c44ceff4e09fea75fb99da1f02a0e23d10",
)
MODES = ("original-reference", "nas-classic", "nas-native")
req = legacy.require


def independent_advance(word):
    # Polynomial long division, rather than a 32-step LFSR.
    v = word << 32
    poly = (1 << 32) | 0x04c11db7
    while v.bit_length() > 32:
        v ^= poly << (v.bit_length() - 33)
    return v


def independent_inner(payload):
    req(len(payload) % 4 == 0, "unaligned inner payload")
    v = 0x52325032
    for i in range(0, len(payload), 4):
        v = independent_advance(v ^ int.from_bytes(payload[i:i+4], "little"))
    return v


def verify(image):
    outer = legacy.verify(image)
    inner = []
    decoded = []
    for bank, (start, length) in enumerate(W1):
        block = codec.transform(image[start:start+length])
        req(codec.transform(block) == image[start:start+length], "codec inverse")
        a = codec.inner_checksum(block[:-4])
        b = independent_inner(block[:-4])
        req(a == b == int.from_bytes(block[-4:], "little"),
            f"W1 bank {bank} inner checksum mismatch")
        decoded.append(block)
        inner.append({"bank": bank, "value": f"{a:08X}", "decoded_sha256": legacy.sha(block)})
    return {"outer": outer, "inner": inner}, decoded


def validate_manifest(m, decoded, image):
    req(type(m) is dict and set(m) == {"schema", "id", "baseline_sha256", "mode", "status", "edits"},
        "invalid v2 manifest keys")
    req(type(m["schema"]) is int and m["schema"] == 2, "invalid schema")
    req(isinstance(m["id"], str) and re.fullmatch(r"[A-Za-z0-9_-]{1,80}", m["id"]), "invalid id")
    req(m["baseline_sha256"] == SHA, "manifest baseline mismatch")
    req(m["mode"] in MODES and m["status"] == "experimental-not-approved", "invalid mode/status")
    req(type(m["edits"]) is list, "edits must be list")
    req(m["mode"] != "nas-native", "native integration blocked: placement/ABI not qualified")
    req(m["mode"] != "original-reference" or not m["edits"], "original mode prohibits edits")
    occupied = set()
    edits = []
    for e in m["edits"]:
        req(type(e) is dict and set(e) == {"finding","window","bank","offset","expected","replacement"}, "invalid edit keys")
        req(isinstance(e["finding"], str) and re.fullmatch(r"F[0-9]{2,}", e["finding"]), "invalid finding")
        req(isinstance(e["offset"], str) and re.fullmatch(r"0x[0-9a-fA-F]{4}", e["offset"]), "invalid offset")
        for key in ("expected","replacement"):
            req(isinstance(e[key], str) and re.fullmatch(r"(?:[0-9a-fA-F]{2})+", e[key]), "invalid hex")
        old, new = (bytes.fromhex(e[k]) for k in ("expected","replacement"))
        req(len(old) == len(new) and old != new, "invalid edit length/no-op")
        offset = int(e["offset"], 16)
        end = offset + len(old)
        if e["window"] == "W1":
            req(type(e["bank"]) is int and e["bank"] in (0,1), "W1 requires explicit bank")
            banks = (e["bank"],)
            req(end <= W1[banks[0]][1]-4, "W1 edit outside decoded payload")
            buf = decoded[banks[0]]
            req(buf[offset:end] == old, "W1 expected bytes mismatch")
        elif e["window"] == "W2":
            req(e["bank"] == "both", "W2 requires both copies")
            banks = (0,1)
            req(end <= legacy.CODE_END, "W2 edit outside bounded payload")
            req(all(image[W2[b]+offset:W2[b]+end] == old for b in banks), "W2 expected bytes mismatch")
        else:
            raise ValueError("unknown window")
        for b in banks:
            start = (W1[b][0] if e["window"] == "W1" else W2[b]) + offset
            span = set(range(start, start+len(old)))
            req(not (span & occupied), "overlapping edits")
            occupied |= span
            edits.append((e["window"], b, offset, old, new, e["finding"]))
    return sorted(edits)


def build(data, manifest):
    req(legacy.sha(data) == SHA, "unexpected baseline SHA-256")
    before, decoded = verify(data)
    req(tuple(legacy.sha(x) for x in decoded) == DECODED_SHA, "baseline decoded hash mismatch")
    edits = validate_manifest(manifest, decoded, data)
    # Distinct components, independently rebuilt. Preserve all unclassified bytes.
    w1 = [bytearray(x[:-4]) for x in decoded]
    w2 = [bytearray(data[p:p+0xfff0]) for p in W2]
    allowed = set()
    def allow(p, n):
        allowed.update(range(p,p+n))
    for window, bank, off, old, new, _ in edits:
        start = W1[bank][0] if window == "W1" else W2[bank]
        (w1 if window == "W1" else w2)[bank][off:off+len(new)] = new
        # The XOR transform is byte-local, so payload edits cannot affect unrelated bytes.
        allowed.update(start+off+i for i,(a,b) in enumerate(zip(old,new)) if a != b)
        base = legacy.BANKS[bank]
        if window == "W1":
            allow(start+W1[bank][1]-4,4)
            allow(base+0xfffc,4)
        else:
            allow(base+0x1fff8,4)
        for pos in (0x208,0x3fc,0x1fffc):
            allow(base+pos,4)
    output = bytearray(data)
    for bank, (start,length) in enumerate(W1):
        inner = codec.inner_checksum(w1[bank])
        req(inner == independent_inner(w1[bank]), "inner implementations disagree")
        output[start:start+length] = codec.transform(w1[bank]+inner.to_bytes(4,"little"))
        p = W2[bank]
        output[p:p+0xfff0] = w2[bank]
        base = legacy.BANKS[bank]
        # Dependency order: W1/W2 CRC, footer, mirror, header.
        for index in (2,3,4):
            lo,hi,name = legacy.FIELDS[index]
            output[base+hi:base+hi+4] = legacy.field(output,base,lo,hi,name).to_bytes(4,"big")
        output[base+0x208:base+0x20c] = output[base+0x1fffc:base+0x20000]
        output[base+0x3fc:base+0x400] = legacy.field(output,base,*legacy.FIELDS[0]).to_bytes(4,"big")
    after, check = verify(output)
    req(all(check[b][:-4] == w1[b] for b in (0,1)), "decoded payload verification failed")
    req(all(output[p:p+0xfff0] == w2[b] for b,p in enumerate(W2)), "W2 verification failed")
    changed = {i for i,(a,b) in enumerate(zip(data,output)) if a != b}
    req(changed <= allowed, "unexpected changed bytes")
    req(bool(changed) == bool(edits), "unexpected no-op")
    # Explicit preservation checks supplement the independent diff whitelist.
    req(output[0x40000:] == data[0x40000:], "device-specific suffix changed")
    for bank, (start,length) in enumerate(W1):
        base = legacy.BANKS[bank]
        req(output[base+0x400:base+0x1000] == data[base+0x400:base+0x1000],
            "bank config/reserved bytes changed")
        req(output[start+length:base+0xfffc] == data[start+length:base+0xfffc],
            "W1 unclassified tail changed")
    report = {
        "schema":2, "id":manifest["id"], "mode":manifest["mode"], "status":manifest["status"],
        "baseline_sha256":SHA, "output_sha256":legacy.sha(output),
        "manifest_sha256":legacy.sha(json.dumps(manifest,sort_keys=True,separators=(",",":")).encode()),
        "size":len(output), "changed_bytes":len(changed),
        "changed_offsets":[f"0x{i:05X}" for i in sorted(changed)],
        "allowed_offsets":[f"0x{i:05X}" for i in sorted(allowed)],
        "edits":[{"window":w,"bank":b,"offset":f"0x{o:04X}","finding":f,
                  "expected":old.hex(),"replacement":new.hex()} for w,b,o,old,new,f in edits],
        "crc_before":before, "crc_after":after,
        "outside_allowed_ranges_unchanged":True, "configuration_preserved":True,
        "hardware_validated":False,"release_approved":False,
        "rollback":"verified original input; device recovery not validated",
    }
    return bytes(output),report


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("input",type=Path)
    p.add_argument("manifest",type=Path)
    p.add_argument("--experimental-output-dir",type=Path)
    a = p.parse_args()
    try:
        data = legacy.load(a.input)
        image, report = build(data,legacy.strict_json(a.manifest))
        if a.experimental_output_dir is not None:
            dest = a.experimental_output_dir
            dest.mkdir(mode=0o700,exist_ok=False)
            with (dest/"EXPERIMENTAL_NOT_APPROVED.bin").open("xb") as f:
                f.write(image)
            req(legacy.sha((dest/"EXPERIMENTAL_NOT_APPROVED.bin").read_bytes()) == report["output_sha256"],"readback mismatch")
            with (dest/"report.json").open("x",encoding="utf-8") as f:
                json.dump(report,f,indent=2,sort_keys=True)
        print(json.dumps(report,indent=2,sort_keys=True))
    except (OSError,ValueError,TypeError,zipfile.BadZipFile) as exc:
        print(f"FAIL: {exc}",file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
