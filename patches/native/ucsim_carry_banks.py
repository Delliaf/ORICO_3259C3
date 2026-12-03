#!/usr/bin/env python3
"""Source-only C52 target-byte contract probe; no original SPI or hardware."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import owner_pack as p
import build as base

STARTS=(0xca3c,0xcaa2)
EXPECTED=16640
BODY_SHA='0c9b6c767ff9eb9e67dec29a5dd9bdf8c61bb2a5d63cd850b2258c04004b292b'


def require(ok,message):
    if not ok: raise ValueError(message)


def fixture():
    # Preserve the C caller's entire bank/scratch state while invoking the target
    # in any architectural register bank. C52 has one DPTR; no denied-read/IRQ.
    names=['psw_seed','got_a','got_b','got_psw','got_l','got_h','expected_sp','got_sp']+[f'got_r{i}' for i in range(8)]
    out=['#include <stdint.h>',
         'volatile __data __at(0x50) uint8_t marker;',
         'volatile __data __at(0x51) uint32_t cases;']
    out += [f'volatile __data __at(0x{0x30+i:02x}) uint8_t {n};' for i,n in enumerate(names)]
    out += ['volatile __xdata __at(0x4c06) uint8_t guard_lo;',
            'volatile __xdata __at(0x4c07) uint8_t input[4];',
            'volatile __xdata __at(0x4c0b) uint8_t guard_hi;']
    saved=list(range(32))+[0xe0,0xf0,0xd0,0x82,0x83]
    for entry in STARTS:
        out += [f'static void invoke_{entry:04x}(void) __naked {{',' __asm']
        out += [f' push 0x{x:02x}' for x in saved]
        out += [' mov 0xd0,_psw_seed',' mov a,#0x5a',' mov b,#0x6d',' mov dptr,#0x1234']
        out += [f' mov r{i},#0x{0x91+i:02x}' for i in range(8)]
        out += [' mov _expected_sp,sp',f' lcall 0x{entry:04x}',
                ' mov _got_a,a',' mov _got_b,b',' mov _got_psw,0xd0',
                ' mov _got_l,0x82',' mov _got_h,0x83',' mov _got_sp,sp']
        out += [f' mov _got_r{i},r{i}' for i in range(8)]
        out += [f' pop 0x{x:02x}' for x in reversed(saved)]
        out += [' ret',' __endasm;','}']
    out += [r'''
void probe_done(void){for(;;){}}
static void check_case(uint8_t entry){
 uint8_t hit=0,nz,i;
 uint8_t before[4];
 for(i=0;i<4;i++)before[i]=input[i];
 while(hit<4u&&!before[hit])++hit;
 nz=hit<4u;
 guard_lo=0x5c;guard_hi=0xa3;
 if(entry)invoke_caa2();else invoke_ca3c();
 if(got_r0!=0x91||got_r1!=0x92||got_r2!=0x93||got_r3!=0x94||
    got_r4!=0x95||got_r5!=0x96||got_r6||got_r7!=nz||
    got_a!=(nz?0u:255u)||got_b!=0x6d||got_sp!=expected_sp||
    (got_psw&0xfdu)!=((psw_seed&0x38u)|(nz?0x40u:0x80u))||
    got_l!=(nz?7u+hit:10u)||got_h!=0x4c||
    guard_lo!=0x5c||guard_hi!=0xa3){
  marker=0xe1;probe_done();
 }
 for(i=0;i<4;i++)if(input[i]!=before[i]){marker=0xe2;probe_done();}
 ++cases;
}
void main(void){
 uint8_t entry,bank,flags,i,j,v,mask;
 __asm mov sp,#0x6f __endasm;
 marker=0x11;cases=0;
 for(entry=0;entry<2;entry++)for(bank=0;bank<4;bank++)for(flags=0;flags<2;flags++){
  psw_seed=(bank<<3)|(flags?0xe4u:0u);
  for(mask=0;mask<16;mask++){
   for(i=0;i<4;i++)input[i]=(mask&(1u<<i))?255u:0u;
   check_case(entry);
  }
  for(i=0;i<4;i++){
   v=0;
   do{
    for(j=0;j<4;j++)input[j]=j==i?v:0;
    check_case(entry);
   }while(++v);
  }
 }
 marker=0xa5;probe_done();
}
''']
    return '\n'.join(out)+'\n'


def execute(toolroot):
    # No fresh module compilation: exact prior linked bytes recovered and
    # independently compiled by INFRA TASK-17-003; compile only new harness.
    modules=p.transfer.verify_bundle(p.recovered_bundle())
    body=modules['carry_zero_ca3c']
    require(body==modules['carry_zero_caa2'] and len(body)==34 and
            hashlib.sha256(body).hexdigest()==BODY_SHA,'registered carry body')
    toolroot=toolroot.resolve()
    sdcc=toolroot/'bin/sdcc';sim=toolroot/'bin/ucsim_51'
    env={**os.environ,'PATH':str(toolroot/'bin')+os.pathsep+os.environ.get('PATH',''),'SDCC_HOME':str(toolroot)}
    def run(argv,td,stdin=None):
        completed=subprocess.run([str(x) for x in argv],cwd=td,env=env,input=stdin,
                                 capture_output=True,text=True,timeout=180)
        require(completed.returncode==0,Path(str(argv[0])).name+' exit '+str(completed.returncode)+' '+completed.stderr[-400:])
        return completed.stdout
    with tempfile.TemporaryDirectory(prefix='w08-c52-banks-') as name:
        td=Path(name)
        cc=run([sdcc,'--version'],td).splitlines()[0];ver=run([sim,'-v'],td).strip()
        require('4.5.0 #15242' in cc and '0.8.15' in ver,'wrong tools')
        src=td/'probe.c';src.write_text(fixture())
        run([sdcc,'-mmcs51','--model-small','--std-c11','--code-loc','0x0100',
             '--code-size','0x2000','--iram-size','0x100','-o','probe.ihx',src],td)
        mem=base.parse_ihx((td/'probe.ihx').read_text())
        require(min(mem)>=0x100 and max(mem)<0x2100,'fixture code extent')
        mt=(td/'probe.map').read_text()
        marker=base.symbol(mt,'_marker');cases=base.symbol(mt,'_cases');done=base.symbol(mt,'_probe_done')
        require(marker==0x50 and cases==marker+1,'fixture result layout')
        def simulate(mutant=None):
            m=dict(mem)
            for entry in STARTS:
                code=bytearray(body)
                if mutant==entry:
                    require(code[4]==0x70,'branch mutation precondition')
                    code[4]=0x60
                base.merge(m,entry,code)
            ihx=td/'test.ihx';ihx.write_text(base.encode_ihx(m))
            require(base.parse_ihx(ihx.read_text())==m,'HEX roundtrip')
            commands=f'break 0x{done:04x}\nrun\ndump iram 0x{marker:02x} 0x{cases+3:02x}\nquit\n'
            log=run([sim,'-t','C52','-R','1','-b','-q','-c','-',ihx],td,commands)
            require(f'Stop at 0x{done:06x}' in log,'missing terminal breakpoint')
            row=re.search(rf'^0x{marker:02x}\s+([0-9a-f]{{2}}) ((?:[0-9a-f]{{2}} ?){{4}})\b',log,re.M)
            require(row is not None,'missing result marker')
            return int(row[1],16),int.from_bytes(bytes.fromhex(row[2]),'little')
        good=simulate()
        require(good==(0xa5,EXPECTED),'target fixture failed: '+str(good))
        negatives={}
        for entry in STARTS:
            result=simulate(entry)
            require(result[0] in (0xe1,0xe2) and result[1]<EXPECTED,'mutation escaped')
            negatives[f'{entry:04X}']={'marker':result[0],'completed_before_rejection':result[1]}
        return {'schema':1,'compiler':cc,'ucsim':ver,'harness_sha256':hashlib.sha256(src.read_bytes()).hexdigest(),
                'body_sha256':BODY_SHA,'candidate_cases':good[1],'entries':[f'{x:04X}' for x in STARTS],
                'register_banks':4,'psw_seeds_per_bank':2,'negative_controls':negatives,
                'scope':'standard C52, IRQ off, single DPTR; synthetic XRAM and candidate normal returns',
                'original_input_used':False,'original_equivalence_proven':False,'ordered_bus_proven':False,
                'denied_read_proven':False,'hardware_validated':False,'release_approved':False,'image_exported':False}


if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('toolroot',type=Path);args=ap.parse_args()
    print(json.dumps(execute(args.toolroot),sort_keys=True,indent=2))
