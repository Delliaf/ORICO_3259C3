#!/usr/bin/env python3
"""Offline original-code witnesses: direct SFR and XDATA are different operations.
No device transport, firmware modification or physical alias model.
"""
import argparse
import hashlib
import json
import sys
from pathlib import Path
BASE = '6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
VM_HASH = '814ff9bf97790a4d59a6b0d961480fb1e86f9b7c89acb8a20df93ce772f94c3e'


def run(root, flash):
    raw = flash.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == BASE
    w = raw[0x10000:0x1df65]
    assert w == raw[0x30000:0x3df65]
    vm = root / 'phase10/vm_w1.py'
    assert hashlib.sha256(vm.read_bytes()).hexdigest() == VM_HASH
    sys.path.insert(0, str(vm.parent))
    from vm_w1 import VM
    log_cases = fd_cases = 0
    for bank in range(4):
        for ea in (0, 1):
            for e8 in range(256):
                values = (e8 ^ 0x11, e8 ^ 0x22, e8 ^ 0x44)
                x = dict(zip((0x7ce1, 0x7cd8, 0x7cdc), values))
                x[0xe8] = e8 ^ 0xff
                v = VM(w, x=x, d={0x86:0, 0xa8:ea << 7, 0xd0:bank << 3, 0xe8:e8})
                assert v.run(0xad8c, stub=(0xdcd9, 0xce80, 0xddae)) == ('ret', 0xadd3)
                assert [z for _, t, z in v.calls if t == 0xdcd9] == list(b'mbto=')
                assert [z for _, t, z in v.calls if t == 0xce80] == [ea, e8, *values]
                assert v.reads == [0x7ce1, 0x7cd8, 0x7cdc] and not v.writes
                assert v.get(0xe8) == e8 and v.get(0xa8) == ea << 7
                log_cases += 1
    for address in (0x20, 0x81, 0x99, 0xe8):
        for value in range(256):
            # Synthetic XDATA, deliberately different direct byte. Not a physical alias test.
            cdb = bytes.fromhex('df10000001000000000000fd')
            cdb = cdb[:6] + address.to_bytes(2, 'big') + cdb[8:]
            x = {0x35df+i:b for i,b in enumerate(cdb)}
            x[address] = value
            v = VM(w, x=x, d={0x86:0, 0xa8:0x80, address:value ^ 0xff})
            assert v.run(0x0ce9) == ('ret', 0x0d4a)
            assert v.x[0x3a00] == value and v.get(address) == value ^ 0xff
            assert [a for a in v.reads if a == address] == [address]
            fd_cases += 1
    return {'baseline_sha256':BASE, 'vm_sha256':VM_HASH, 'original_log_argument_cases':log_cases, 'original_fd_distinct_space_cases':fd_cases, 'physical_alias_model':False, 'logger_output_stubbed':True, 'hardware_io':False}

if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('phase16_root', type=Path)
    p.add_argument('raw_flash', type=Path)
    a = p.parse_args()
    print(json.dumps(run(a.phase16_root, a.raw_flash), sort_keys=True, indent=2))
