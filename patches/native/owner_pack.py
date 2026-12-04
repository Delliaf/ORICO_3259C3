#!/usr/bin/env python3
"""Owner-local stage B: exact registered module bytes -> in-memory SPI.
Never writes an image or substitutes for the full integration gates.
Historical recovery is explicitly not a fresh compiler invocation.
"""
import argparse
import hashlib
import itertools
import json
from pathlib import Path
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[2]
PINS = {
    'patches/builder.py':'59f5ece201417b64e4ed181304eb1e9fff249def',
    'patches/builder_v2.py':'abb340ea567dbd5ed0c45f7fca2dd67ed900d729',
    'patches/window1_codec.py':'b5acec43035105cb99af4f02c80df14c85ee09f3',
    'patches/native/ci_compile.py':'0e6dcc4dd6c91a81937b6187523357378cba6268',
    'patches/experiments/exp05_diag_recovery.py':'401bfb7eb6d1caa1ff10e05000780c47ad06cfe5',
}


def require(ok,message):
    if not ok:
        raise ValueError(message)


def blob(data):
    return hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()


def verify_tools():
    for name,digest in PINS.items():
        path=ROOT/name
        require(path.resolve().is_relative_to(ROOT) and blob(path.read_bytes())==digest,'tool source pin: '+name)


# Import only the pinned packing/transfer code; no compiler or original is downloaded.
verify_tools()
sys.path[:0]=[str(ROOT/'patches/native'),str(ROOT/'patches'),str(ROOT/'patches/experiments')]
import ci_compile as transfer
import builder as legacy
import builder_v2 as packer
import exp05_diag_recovery as recovery

# Known linked bytes recovered from W08-owned C/ASM source. No copied original
# executable spans. Digests are checked against the previously pinned registry.
RECOVERED = (
    'ef30e7047f2c804a30e5047f26804320e00502a1d0803eed30e7047f2b803330e60b3002047f1580297f23802530e5047f20801e30e4047f03801730e3047f27801030e2047f28800930e1047f0180027f2e02a1cd',
    '904b00e0e5e060037f0022a3e0e5e060037f0122a3e0e5e060037f0222a3e060037f03227fff22',
    '904c07e07010a3e0700ca3e07008a3e070047f0080027f017e00ef24ffb322000000',
    '904c07e07010a3e0700ca3e07008a3e070047f0080027f017e00ef24ffb322000000',
    '74ab90e792f0a374f1f022',
    '743290f69df074fa90f69ff074aa90e7c2f0a3748df022',
    '7fd97ee78f2d8e2cee90e7ddf0a3eff0ee90e7dbf0a3eff074ad90e7d9f0a374a0f022',
)
# original span SHA256, finding, original W1 caller (if applicable)
ORIGINAL = (
    ('da73a31da0b7cef100e0e7ec28cd90087d744b7a15aac40c6b2c227a615e3ebd','F05',None),
    ('8d87487da0914832826a33ee9a19b442ebec207e21238a833f4598402236fe64','F08',None),
    ('80cc68cf60a6b4003aad7264604abea1c2d6310cc963cd8aea3ea9dfc72a6ced','F08',None),
    ('80cc68cf60a6b4003aad7264604abea1c2d6310cc963cd8aea3ea9dfc72a6ced','F08',None),
    ('788e6d4f15510e0f4d1a45c9fb2d4c8a4c2f91bca7fc6de3cc40fd96b8d1451e','F08',0x93ab),
    ('18c0926caf7fb8385f9b364658046c41593903475aaea8a13165fa51d70b2414','F08',0x93ae),
    ('7d5311ed75ced4ad393459682b8cd153100503e6aab4bde4539d72fed24159aa','F08',0x93a5),
)
PROFILES = {
    'original-reference': ((),False,legacy.SHA,0),
    'classic-exp05': ((),True,recovery.EXP05,418),
    'w1-only': ((4,5,6),False,'28d8c8134553b1d1d6a7e21eb538400828b03d34878009e51d64360bf8a05f3d',61),
    'hybrid-exp05': ((0,1,2,3),True,'8085893d8bc479b86726979b8b515c8238fa3c901c01291ad0aac34824ad672f',680),
    'joint-exp05': (tuple(range(7)),True,'9c7c2fc197fa4736a3960abdde168f5a13628629eb639abc9578b10f9b858c50',729),
}


def recovered_bundle():
    # In-memory schema-compatible container, no claim of CI attestation.
    return {**transfer.metadata(),'modules':[transfer.module_row(spec,bytes.fromhex(code))
             for spec,code in zip(transfer.MODULES,RECOVERED)]}


def edit(window,bank,addr,old,new,finding):
    return {'window':window,'bank':bank,'offset':f'0x{addr:04X}','expected':old.hex(),
            'replacement':new.hex(),'finding':finding}


def build(raw,profile,bundle=None,*,origin='none'):
    require(profile in PROFILES,'unknown profile; standalone Native unavailable')
    require(legacy.sha(raw)==legacy.SHA,'original baseline required')
    indices,classic,expected,expected_count=PROFILES[profile]
    require((bundle is not None)==bool(indices),'bundle required only for selected modules')
    require(origin in (('external-verified-bytes','historical-digest-recovery') if indices else ('none',)),'bundle origin')
    codes=transfer.verify_bundle(bundle) if indices else {}
    _,decoded=packer.verify(raw)
    edits=[];modules=[]
    if classic:
        for (addr,old,new),finding in zip(recovery.PATCHES,('F01','F02','F07')):
            edits.append(edit('W2','both',addr,bytes.fromhex(old),bytes.fromhex(new),finding))
        for addr,old_hash,new_hash,encoded in recovery.SPANS:
            new=bytes.fromhex(encoded);old=raw[0x10000+addr:0x10000+addr+len(new)]
            require(legacy.sha(old)==old_hash and legacy.sha(new)==new_hash,'EXP05 span pin')
            edits.append(edit('W2','both',addr,old,new,'F03'))
    for i in indices:
        name,window,banks,addr,size,linked,digest=transfer.MODULES[i]
        old_hash,finding,caller=ORIGINAL[i]
        new=codes[name]
        if window=='W1':
            old=decoded[0][addr:addr+size]
            require(banks==(0,) and decoded[0][caller:caller+3]==bytes((0x12,addr>>8,addr&255)),'W1 caller pin')
            bank=0
        else:
            old=raw[0x10000+addr:0x10000+addr+size]
            require(banks==(0,1) and old==raw[0x30000+addr:0x30000+addr+size],'W2 copies')
            bank='both'
        require(legacy.sha(old)==old_hash and legacy.sha(new)==digest,'module span pin: '+name)
        edits.append(edit(window,bank,addr,old,new,finding))
        modules.append({'name':name,'window':window,'banks':list(banks),'start':f'0x{addr:04X}',
                        'linked_size':linked,'reserved_size':size,'sha256':digest,
                        'original_span_sha256':old_hash,'code_data_reachability_proven':False,
                        'irq_proven':False,'profile':'report-only' if window=='W1' else 'experimental'})
    manifest={'schema':2,'id':'EXP-20261203-w08-cross-window' if profile=='joint-exp05' else 'W08-transfer-'+profile,
              'baseline_sha256':legacy.SHA,'mode':'original-reference' if not edits else 'nas-classic',
              'status':'experimental-not-approved','edits':edits}
    image,report=packer.build(raw,manifest)
    require(legacy.sha(image)==expected and (expected_count is None or report['changed_bytes']==expected_count),'profile identity')
    require(packer.build(raw,{**manifest,'edits':list(reversed(edits))})[0]==image,'order dependence')
    recovery.verify(image)
    if profile=='classic-exp05':
        require(recovery.recover(raw)==image,'independent classic reconstruction')
    # Do not publish original expected bytes or full image, only digest and offsets.
    return image,{'profile':profile,'baseline_sha256':legacy.SHA,'sha256':expected,
            'size':len(image),'changed_bytes':report['changed_bytes'],'changed_offsets':report['changed_offsets'],
            'module_map':modules,'functional_exp05':classic,'bundle_origin':origin,'source_blob_pins':PINS,
            'manifest_sha256':report['manifest_sha256'],'reproducible_repack':True,
            'configuration_preserved':report['configuration_preserved'],'outer_checksums':10,'inner_checksums':2,
            'standalone_native':False,'fresh_compilation_proven':False,'ci_attestation_verified':False,
            'packed_image_full_qualification':'not-run','hardware_validated':False,'release_approved':False,
            'image_exported':False,'gates':{'G0':'offline-only','G1':'pass-offline','G2':'not-run','G3':'not-run','G4':'not-run','G5':'not-run','G6':'blocked'}}


def joint_diag(raw,image,phase16):
    require(legacy.sha(raw)==legacy.SHA and legacy.sha(image)==PROFILES['joint-exp05'][2],'exact joint image required')
    recovery.verify(image)
    VM=recovery.vm_class(phase16)
    n=recovery.OBSERVED
    lbas=(0,1,n-2,n-1,n,n+1,(1<<48)-1,(1<<48)+n-1)
    sizes=(0,1,2,32768,0xffffffff)
    scenarios={'observed':{0:n,1:n},'synthetic_smaller':{0:n,1:n-1},'synthetic_zero':{0:n,1:0},
               'synthetic_stale_larger':{0:n,1:n+1}}
    results={name:{'accepted':0,'rejected':0,'zero':0,'table_consulted':0,'accepted_beyond_observed':0} for name in scenarios}
    original_invalid=0;original_cases=0;unknown=0
    for p in (0x10000,0x30000):
        original=raw[p:p+0xdf65];code=image[p:p+0xdf65]
        for rb,idx,lba,count in itertools.product(range(4),(0,1),lbas,sizes):
            pc,v=recovery.execute(VM,original,rb,idx,lba,count,scenarios['observed'])
            require(pc==(0x3168 if count else 0x31d4),'original local terminal')
            require(not any(a in range(0x4cfe,0x4d04) or a in range(0x4d76,0x4d7c) for a in v.reads),'original table read')
            beyond=bool(count and (lba>=n or count>n-lba))
            original_invalid+=beyond;original_cases+=1
            for label,tables in scenarios.items():
                state,consult=recovery.classify(VM,code,rb,idx,lba,count,tables)
                r=results[label];r[state]+=1;r['table_consulted']+=consult
                r['accepted_beyond_observed']+=bool(state=='accepted' and beyond)
        for rb,idx in itertools.product(range(4),range(2,8)):
            try:
                recovery.execute(VM,code,rb,idx,n-1,1,scenarios['observed'])
            except ValueError as exc:
                require('unobserved XDATA read' in str(exc),'unexpected trap');unknown+=1
            else:
                raise ValueError('unknown context fixture escaped')
    require(results['observed']['accepted_beyond_observed']==0 and results['synthetic_stale_larger']['accepted_beyond_observed']>0,'freshness counterexample')
    return {'image_sha256':legacy.sha(image),'diag_source_blob':recovery.DIAG_BLOB,'observed_blocks':n,
            'original_cases':original_cases,'original_nonzero_beyond_observed':original_invalid,
            'candidate_cases':original_cases*len(scenarios),'results':results,'unknown_context_fixture_traps':unknown,
            'capacity_freshness_proven':False,'physical_mapping_proven':False,'host_completion_proven':False,
            'scope':'exact joint packed W2 parser, abstract VM stack/carry, selector0, stable fixture; not a full session'}


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('profile',choices=tuple(PROFILES));p.add_argument('baseline',type=Path)
    group=p.add_mutually_exclusive_group();group.add_argument('--bundle',type=Path);group.add_argument('--recover-historical',action='store_true')
    p.add_argument('--phase16',type=Path,help='optional exact joint EXP05 bounded local DIAG replay')
    a=p.parse_args(argv)
    try:
        require(not a.phase16 or a.profile=='joint-exp05','DIAG replay requires exact joint profile')
        require(not a.recover_historical or PROFILES[a.profile][0],'recovery only for module profiles')
        bundle=transfer.read_bundle(a.bundle) if a.bundle else recovered_bundle() if a.recover_historical else None
        origin='external-verified-bytes' if a.bundle else 'historical-digest-recovery' if a.recover_historical else 'none'
        raw=legacy.load(a.baseline);image,report=build(raw,a.profile,bundle,origin=origin)
        report['input_kind']='two-dump-zip' if zipfile.is_zipfile(a.baseline) else 'single-raw'
        if a.phase16:
            report['joint_diag']=joint_diag(raw,image,a.phase16);report['gates']['G2']='partial'
        print(json.dumps(report,sort_keys=True,indent=2));return 0
    except (OSError,ValueError,TypeError,KeyError,zipfile.BadZipFile) as exc:
        print('FAIL: '+str(exc),file=sys.stderr);return 1


if __name__=='__main__':
    sys.exit(main())
