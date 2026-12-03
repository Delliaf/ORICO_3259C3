#!/usr/bin/env python3
"""Source-only W1 initializer composition on standard C52, no original SPI."""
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

SPECS=(('startup_acd0',0xacd0),('startup_a999',0xa999),('startup_a5d4',0xa5d4))
EXPECTED=4*2*256*6*3
def require(ok,msg):
    if not ok: raise ValueError(msg)

def fixture():
    names=['psw_seed','seed','got_a','got_b','got_psw','got_l','got_h','expected_sp','got_sp']+[f'got_r{i}' for i in range(8)]
    out=['#include <stdint.h>',
         'volatile __data __at(0x50) uint8_t marker;',
         'volatile __data __at(0x51) uint32_t cases;',
         'volatile __data __at(0x2c) uint8_t cursor_h;',
         'volatile __data __at(0x2d) uint8_t cursor_l;']
    out += [f'volatile __data __at(0x{0x30+i:02x}) uint8_t {n};' for i,n in enumerate(names)]
    out += ['volatile __xdata __at(0xe791) uint8_t a[4];',
            'volatile __xdata __at(0xf69c) uint8_t cfg[5];',
            'volatile __xdata __at(0xe7c1) uint8_t bpair[4];',
            'volatile __xdata __at(0xe7d8) uint8_t ring[8];']
    saved=list(range(32))+[0xe0,0xf0,0xd0,0x82,0x83]
    for i,(_,entry) in enumerate(SPECS):
        out += [f'static void invoke_{i}(void) __naked {{',' __asm']
        out += [f' push 0x{x:02x}' for x in saved]
        out += [' mov 0xd0,_psw_seed',' mov a,_seed',' mov b,_seed',' mov 0x82,_seed',' mov 0x83,_seed']
        out += [f' mov r{i},_seed' for i in range(8)]
        out += [' mov _expected_sp,sp',f' lcall 0x{entry:04x}',
                ' mov _got_a,a',' mov _got_b,b',' mov _got_psw,0xd0',' mov _got_l,0x82',' mov _got_h,0x83',' mov _got_sp,sp']
        out += [f' mov _got_r{i},r{i}' for i in range(8)]
        out += [f' pop 0x{x:02x}' for x in reversed(saved)]
        out += [' ret',' __endasm;','}']
    out += [r'''
static const __code uint8_t orders[18]={0,1,2, 0,2,1, 1,0,2, 1,2,0, 2,0,1, 2,1,0};
void probe_done(void){for(;;){}}
static void fail(uint8_t error){marker=error;probe_done();}
static void check_case(uint8_t entry,uint8_t done){
 uint8_t expected_a,expected_l,expected_h,i;
 if(entry==0){invoke_0();expected_a=0xf1;expected_l=0x93;expected_h=0xe7;}
 else if(entry==1){invoke_1();expected_a=0x8d;expected_l=0xc3;expected_h=0xe7;}
 else{invoke_2();expected_a=0xa0;expected_l=0xda;expected_h=0xe7;}
 if(got_a!=expected_a||got_l!=expected_l||got_h!=expected_h||got_b!=seed||
    got_sp!=expected_sp||got_r0!=seed||got_r1!=seed||got_r2!=seed||got_r3!=seed||got_r4!=seed||got_r5!=seed||
    got_r6!=(entry==2?0xe7:seed)||got_r7!=(entry==2?0xd9:seed)||
    (got_psw&0xfcu)!=(psw_seed&0xfcu))fail(0xe1);
 /* F1 has odd parity, 8D/A0 even. */
 if((got_psw&1u)!=(entry==0?1u:0u))fail(0xe2);
 if(a[0]!=seed||a[3]!=seed||cfg[0]!=seed||cfg[2]!=seed||cfg[4]!=seed||
    bpair[0]!=seed||bpair[3]!=seed||ring[0]!=seed||ring[7]!=seed)fail(0xe3);
 if(a[1]!=(done&1?0xab:seed)||a[2]!=(done&1?0xf1:seed)||
    cfg[1]!=(done&2?0x32:seed)||cfg[3]!=(done&2?0xfa:seed)||
    bpair[1]!=(done&2?0xaa:seed)||bpair[2]!=(done&2?0x8d:seed))fail(0xe4);
 if(cursor_h!=(done&4?0xe7:seed)||cursor_l!=(done&4?0xd9:seed))fail(0xe5);
 for(i=1;i<=6;i++){
  uint8_t expected=seed;
  if(done&4){if(i==1)expected=0xad;else if(i==2)expected=0xa0;else expected=(i&1)?0xe7:0xd9;}
  if(ring[i]!=expected)fail(0xe6);
 }
 ++cases;
}
void main(void){
 uint8_t bank,flags,order,i,j,entry,done;
 __asm mov sp,#0x6f __endasm;
 marker=0x11;cases=0;
 for(bank=0;bank<4;bank++)for(flags=0;flags<2;flags++){
  psw_seed=(bank<<3)|(flags?0xe4u:0u);
  seed=0;
  do{
   for(order=0;order<6;order++){
    for(i=0;i<4;i++){a[i]=seed;bpair[i]=seed;}
    for(i=0;i<5;i++)cfg[i]=seed;
    for(i=0;i<8;i++)ring[i]=seed;
    cursor_h=seed;cursor_l=seed;done=0;
    for(j=0;j<3;j++){entry=orders[order*3+j];done|=1u<<entry;check_case(entry,done);}
   }
  }while(++seed);
 }
 marker=0xa5;probe_done();
}
''']
    return '\n'.join(out)+'\n'

def execute(toolroot):
    p.transfer.verify_sources()
    modules=p.transfer.verify_bundle(p.recovered_bundle())
    toolroot=toolroot.resolve()
    sdcc=toolroot/'bin/sdcc';sim=toolroot/'bin/ucsim_51'
    env={**os.environ,'PATH':str(toolroot/'bin')+os.pathsep+os.environ.get('PATH',''),'SDCC_HOME':str(toolroot)}
    def run(argv,td,stdin=None):
        c=subprocess.run([str(x) for x in argv],cwd=td,env=env,input=stdin,capture_output=True,text=True,timeout=240)
        require(c.returncode==0,Path(str(argv[0])).name+' exit '+str(c.returncode)+' '+c.stderr[-400:])
        return c.stdout
    with tempfile.TemporaryDirectory(prefix='w08-w1-c52-') as name:
        td=Path(name)
        cc=run([sdcc,'--version'],td).splitlines()[0];ver=run([sim,'-v'],td).strip()
        require('4.5.0 #15242' in cc and '0.8.15' in ver,'wrong tools')
        src=td/'probe.c';src.write_text(fixture())
        lib=toolroot/'share/sdcc'
        run([sdcc,'-mmcs51','--model-small','--std-c11','--nostdinc','-I'+str(lib/'include/mcs51'),'-I'+str(lib/'include'),
             '--nostdlib','-L'+str(lib/'lib/small'),'-lmcs51','-llibsdcc','-llibint','-lliblong',
             '--code-loc','0x0100','--code-size','0x2000','--iram-size','0x100','-o','probe.ihx',src],td)
        mem=base.parse_ihx((td/'probe.ihx').read_text())
        require(min(mem)>=0x100 and max(mem)<0x2100,'fixture code extent')
        mt=(td/'probe.map').read_text()
        marker=base.symbol(mt,'_marker');cases=base.symbol(mt,'_cases');done=base.symbol(mt,'_probe_done')
        require(marker==0x50 and cases==marker+1,'fixture result layout')
        def simulate(mutant=None):
            m=dict(mem)
            for module,entry in SPECS:
                code=bytearray(modules[module])
                if mutant==module: code[1]^=1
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
        for module,entry in SPECS:
            result=simulate(module)
            require(0xe1<=result[0]<=0xe6 and result[1]<EXPECTED,'mutation escaped')
            negatives[module]={'marker':result[0],'completed_before_rejection':result[1]}
        return {'schema':1,'compiler':cc,'ucsim':'0.8.15','harness_sha256':hashlib.sha256(src.read_bytes()).hexdigest(),
                'modules':{name:hashlib.sha256(modules[name]).hexdigest() for name,_ in SPECS},
                'candidate_cases':good[1],'orders':6,'register_banks':4,'psw_seeds_per_bank':2,'seed_values':256,
                'negative_controls':negatives,
                'scope':'standard C52, IRQ off, single DPTR; synthetic XRAM, three candidate initializers in every order; re-seeded caller registers each call',
                'original_input_used':False,'original_equivalence_proven':False,'ordered_bus_proven':False,
                'actual_callers_proven':False,'hardware_validated':False,'release_approved':False,'image_exported':False}

if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('toolroot',type=Path);args=ap.parse_args()
    print(json.dumps(execute(args.toolroot),sort_keys=True,indent=2))
