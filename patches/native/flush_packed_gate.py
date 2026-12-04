#!/usr/bin/env python3
"""Replay pinned W05 FLUSH fixture on exact packed W2 views, using a local C overlay.
No target compilation, physical execution, private input export or release claim.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import zipfile
import owner_pack as p

W05_BLOB = 'f09decf67b262da591b5a5fecbed38b6d511f831'
E2_BLOB = '48c8aece28d0d0adc36215d9d68e8240009ce70c'
E2_SHA = '50ea61e565d2e8254dd19248fcd10e4d38a24051a568a2ca826529add0211ee3'
LIFT_SHA = '449ae6201bf410cf23d4a6ededb790dd42b226457834a3faf4ad3f478364a463'
PROFILES = ('original-reference', 'classic-exp05', 'joint-exp05', 'classic-e2')
SIZE = 0xdf65


def require(ok, message):
    if not ok:
        raise ValueError(message)


def pinned(path, digest):
    data = path.read_bytes()
    require(p.blob(data) == digest, 'Git blob mismatch: ' + path.name)
    return data


def unpack(archive, root):
    require(p.legacy.sha(archive.read_bytes()) == p.recovery.PHASE16, 'Phase16 archive hash')
    names = ('phase2/audit.py', 'phase13/assemble_w1.py', 'phase14/lift_w1.py',
             'phase14/w1_cpu.h', 'phase14/test_lift.py', 'phase15/w2_cpu.h',
             'phase15/out/w2_lift_LOCAL.c')
    with zipfile.ZipFile(archive) as z:
        for name in names:
            out = root / name
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_bytes(z.read(name))
    lift = root / names[-1]
    require(p.legacy.sha(lift.read_bytes()) == LIFT_SHA, 'original lift hash')
    return lift


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def make_profile(raw, name, e2):
    if name == 'classic-e2':
        image, _ = p.packer.build(raw, e2)
        require(p.legacy.sha(image) == E2_SHA, 'E2 identity')
        spans = [(int(e['offset'], 16), len(bytes.fromhex(e['replacement'])),
                  len(bytes.fromhex(e['replacement']))) for e in e2['edits']]
    else:
        indices, classic, _, _ = p.PROFILES[name]
        image, _ = p.build(raw, name, p.recovered_bundle() if indices else None,
                           origin='historical-digest-recovery' if indices else 'none')
        spans = [(a, len(bytes.fromhex(b)), len(bytes.fromhex(b))) for a, _, b in p.recovery.PATCHES] if classic else []
        if classic:
            spans.extend((a, len(bytes.fromhex(b)), n) for (a, _, _, b), n in zip(p.recovery.SPANS, (71,147)))
        spans.extend((a, size, linked) for i in indices for _, w, _, a, size, linked, _ in (p.transfer.MODULES[i],) if w == 'W2')
    return image, sorted(spans)


def overlay(root, lift, stock, code, spans, dst):
    """Strictly replace whole registered instruction spans; reject unknown entries.
    Original C cases outside spans must decode identically on the actual candidate.
    """
    audit = load_module('gate_audit', root/'phase2/audit.py')
    emitter = load_module('gate_emitter', root/'phase14/lift_w1.py')
    assembler = load_module('gate_assembler', root/'phase13/assemble_w1.py').Assembler(root/'phase2/audit.py')
    reserved = set()
    for a, size, linked in spans:
        s = set(range(a, a+size))
        require(0 <= a < a+linked <= a+size <= SIZE and not reserved & s, 'span layout')
        reserved |= s
        require(not any(code[a+linked:a+size]), 'nonzero padding')
    changed = {i for i in range(SIZE) if stock[i] != code[i]}
    require(changed <= reserved, 'unregistered actual changes')
    old_pcs = {int(x, 16) for x in re.findall(r'^case 0x([0-9a-f]{4}):', lift.read_text(), re.M)}
    require(len(old_pcs) == 28953, 'original lift instruction count')
    for pc in old_pcs:
        n, ins, target = audit.dec(stock, pc)
        span = set(range(pc, pc+n))
        require(not span & reserved or span <= reserved, 'partial original instruction replaced')
        if pc not in reserved:
            require(stock[pc:pc+n] == code[pc:pc+n] and audit.dec(code, pc) == (n, ins, target), 'stale original lift case')
    lines = []
    entries = []
    for a, size, linked in spans:
        pc = a
        while pc < a+linked:
            n, ins, target = audit.dec(code, pc)
            require(n > 0 and pc+n <= a+linked and assembler.encode(pc, ins) == code[pc:pc+n], 'overlay decode/reencode')
            require(not (ins.startswith('MOVX') and '@DPTR' not in ins), 'unmodeled overlay MOVX')
            line = emitter.emit(dict(offset=pc, instruction_or_note=ins, target=target, bytes=code[pc:pc+n].hex()))
            line = line.replace('dp_get(s)', 'w2_dp_get(s)').replace('dp_put(s,', 'w2_dp_put(s,')
            prefix = f'case 0x{pc:04x}: '
            require(line.startswith(prefix), 'case prefix')
            line = prefix + 'hits++; visited[s->pc]=1; ' + ('if(direct_get(s,0x86)>1)return W2_DPTR_SELECTOR_UNKNOWN; ' if 'DPTR' in ins else '') + line[len(prefix):]
            lines.append(line)
            entries.append(pc)
            pc += n
        require(pc == a+linked, 'linked extent')
    # Non-entry bytes and padding in any registered range never fall back to stock.
    conditions = ' || '.join(f'(s->pc>=0x{a:04x} && s->pc<0x{a+size:04x})' for a,size,_ in spans) or '0'
    dst.write_text('#include "w2_cpu.h"\nextern int original_w2_step(w1_cpu *s);\n'
                   'static unsigned long long hits; static unsigned char visited[65536];\n'
                   'unsigned long long overlay_hits(void){return hits;}\n'
                   'unsigned overlay_visited(unsigned a){return a<65536?visited[a]:0;}\n'
                   'int w2_step(w1_cpu *s){if(!s)return W1_BAD_BANK;uint8_t v=0,w=0;unsigned n=0;(void)v;(void)w;(void)n;\n'
                   'switch(s->pc){\n'+'\n'.join(lines)+'\ndefault:break;}\n'
                   f'if({conditions})return W1_UNMAPPED;\nreturn original_w2_step(s);}}\n')
    return entries, len(changed), len(reserved)


def adapt_fixture(data):
    source = data.decode('utf-8')
    changes = (
        ('def run(backup,root,stage_iu=False):', 'def run(backup,root,stage_iu=False, *, candidate, library):'),
        ('code=[raw[0][i:i+0xdf65] for i in (0x10000,0x30000)]', 'code=[candidate[i:i+0xdf65] for i in (0x10000,0x30000)]'),
        ("lib=pathlib.Path(td)/'ref.so';subprocess.run(['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-fPIC','-shared','-I'+str(root/'phase14'),'-I'+str(root/'phase15'),str(lift),'-o',str(lib)],check=True)", 'lib=library'),
    )
    for old,new in changes:
        require(source.count(old)==1, 'fixture adaptation mismatch')
        source=source.replace(old,new)
    ns={'__name__':'pinned_fixture'}
    exec(compile(source,'pinned_w05_flush_fixture.py','exec'),ns)
    return ns['run']


def evaluate(backup, archive, fixture, e2_path, profiles=PROFILES):
    raw=p.recovery.load(backup)
    e2=json.loads(pinned(e2_path,E2_BLOB))
    replay=adapt_fixture(pinned(fixture,W05_BLOB))
    import ctypes as C
    with tempfile.TemporaryDirectory(prefix='w08-flush-') as td:
        root=Path(td)
        lift=unpack(archive,root)
        include=['-I'+str(root/'phase14'),'-I'+str(root/'phase15')]
        obj=root/'original.o'
        subprocess.run(['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-fPIC',*include,'-Dw2_step=original_w2_step','-c',str(lift),'-o',str(obj)],check=True,timeout=180)
        results={}
        for profile in profiles:
            image,spans=make_profile(raw,profile,e2)
            require(image[0x10000:0x10000+SIZE]==image[0x30000:0x30000+SIZE],'candidate W2 mirrors')
            source=root/(profile+'.c');lib=root/(profile+'.so')
            entries,changed,reserved=overlay(root,lift,raw[0x10000:0x10000+SIZE],image[0x10000:0x10000+SIZE],spans,source)
            subprocess.run(['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-fPIC','-shared',*include,str(source),str(obj),'-o',str(lib)],check=True,timeout=60)
            dll=C.CDLL(str(lib));dll.overlay_hits.restype=C.c_ulonglong;dll.overlay_visited.argtypes=[C.c_uint];dll.overlay_visited.restype=C.c_uint
            report=replay(backup,root,True,candidate=image,library=lib)
            require(report['total_cases']==320 and report['cases']['actual_iu_stage_error']==32 and report['cases']['actual_iu_stage_timeout']==32,'FLUSH false-success invariant')
            results[profile]={'image_sha256':p.legacy.sha(image),'changed_w2_bytes_per_bank':changed,'reserved_w2_bytes_per_bank':reserved,
                              'overlay_instructions':len(entries),'overlay_executed_steps':dll.overlay_hits(),
                              'overlay_visited_entries':[f'{a:04X}' for a in entries if dll.overlay_visited(a)],'fixture':report}
        if 'original-reference' in results:
            original=results['original-reference']['fixture']
            require(original['lift_steps']==495488 and original['scheduler_or_entry_turns']==2752 and original['ordered_reads']==39744 and original['ordered_writes']==30272,'W05 original reproduction')
    return {'schema':1,'baseline_sha256':p.legacy.SHA,'w05_fixture_blob':W05_BLOB,'phase16_lift_sha256':LIFT_SHA,
            'profiles':results,'scope':'packed W2 views with exact changed-span host C overlays; W05 seeded foreground, explicit peripheral events',
            'target_compilation':False,'native_emulator':False,'w1_executed':False,'physical_host_delivery_proven':False,
            'hardware_validated':False,'release_approved':False,'image_exported':False}


if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__)
    for name in ('backup','phase16','w05_fixture','e2_manifest'):ap.add_argument(name,type=Path)
    ap.add_argument('--profile',choices=PROFILES);a=ap.parse_args()
    print(json.dumps(evaluate(a.backup,a.phase16,a.w05_fixture,a.e2_manifest,(a.profile,) if a.profile else PROFILES),sort_keys=True,indent=2))
