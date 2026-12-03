#!/usr/bin/env python3
"""Offline W2 indexed tag lookup and event boundary. No device I/O, no patches."""
import argparse, itertools, json, re, sys, unittest
from pathlib import Path
from register_compare import checked, load_image, BASELINE, decoder, w2_nodes, local_xdata
from lifecycle import slot, set_record, record
from vm_ext import VM
from transport import csvout, hx
COUNTS={}
class Indexed(dict):
    """Explicit synthetic aperture hypothesis: writes to 7806 select four snapshot bytes.
    No claim that hardware implements this model or that indices are SATA NCQ tags.
    """
    def __init__(self,x,rows):super().__init__(x);self.rows=rows
    def get(self,a,default=None):
        if a in (0x780c,0x780d,0x780e,0x780f):
            i=super().get(0x7806,0)
            if i<32:return self.rows[i][a-0x780c]
        return super().get(a,default)
def mem(v,a,n):return [v.x.get(a+i,0) for i in range(n)]
def pair(v,a):return (v.get(a)<<8)|v.get(a+1)
def new(x=None,d=None,bits=None):return VM(W2,x,d,bits)
class Tests(unittest.TestCase):
    def test_tag_lookup(self):
        count=0
        for i,tag,lun,kind in itertools.product(range(32),(0,0x1234,0xffff),range(8),range(5)):
            h,l=tag>>8,tag&255
            rows=[(0,(k&7)<<5,l,h) for k in range(32)]
            rows[i]=(1 if kind!=1 else 0,(lun<<5)|17,l^(1 if kind==2 else 0),h^(1 if kind==3 else 0))
            # kind4: first matching row but LUN does not match request; 8A2E does not inspect 7908.
            v=new(d={0xa8:0xff});v.x=Indexed({0x78e0:1,0x7905:h,0x7906:l,0x7908:lun^int(kind==4)},rows)
            result=v.run(0x8a2e,stop=0x8a86)
            want=kind in (0,4)
            self.assertEqual(result[0], 'stop' if want else 'ret')
            self.assertEqual([a for p,a in v.writes if p==0x7806],list(range(i+1 if want else 32)))
            self.assertEqual(v.x.get(0x351b),lun if want else rows[31][1]>>5)
            count+=1
        # explicit no-event guard and duplicate first match policy
        for flag in (0,1):
            rows=[(1,0x40,0x34,0x12)]*32;v=new();v.x=Indexed({0x78e0:flag,0x7905:0x12,0x7906:0x34},rows)
            self.assertEqual(v.run(0x8a2e,stop=0x8a86)[0],'stop' if flag else 'ret')
            self.assertEqual([a for p,a in v.writes if p==0x7806],[0] if flag else [])
            count+=1
        COUNTS['tag_lookup']=count
    def test_tag_lun_lookup(self):
        count=0
        for i,tag,lun,kind in itertools.product(range(32),(0,0x1234,0xffff),range(8),range(5)):
            h,l=tag>>8,tag&255;rows=[(0,0,l,h)]*32
            rows[i]=(1 if kind!=1 else 0,((lun^int(kind==4))<<5)|3,l^int(kind==2),h^int(kind==3))
            v=new();v.x=Indexed({0x7905:h,0x7906:l,0x7908:lun},rows);v.run(0xa6da)
            self.assertEqual(v.x[0x3fe2],8 if kind==0 else 0)
            self.assertEqual([a for p,a in v.writes if p==0x7806],list(range(i+1 if kind==0 else 32)))
            count+=1
        COUNTS['tag_lun_lookup']=count
    def test_ready_context(self):
        count=0
        for i,hi,dirbit,usb,flag,promote in itertools.product(range(32),range(8),range(2),range(2),range(2),range(2)):
            tag=(i*199+hi*17+0x1234)&65535;h,l=tag>>8,tag&255
            x={0x630c:i|(hi<<5),0x704b:0x80*dirbit|0x15,0x50e6:8,0x50e5:1,0x007b:1,0x006b:0x80,0x4b0c:0xff,0x4b00+i//8:0xff,0x6387:0,**{0x6318+j:0xa0+j for j in range(4)}}
            primary=[3 if promote else 1,0x0b,0x21 if promote else h,0x22 if promote else l,promote,5,6,7]
            shadow=[1,0x1e,h,l,0,9,10,11];set_record(x,i,primary);set_record(x,i+32,shadow)
            v=new(x,{0xa8:0xff}, {0:usb,0x25:flag});v.run(0x3c4f)
            self.assertEqual(v.x[0x4b07],i);self.assertEqual(v.bit(2),dirbit)
            expect=(shadow if promote else primary).copy();expect[0]=2;self.assertEqual(record(v.x,i),expect);self.assertEqual(record(v.x,i+32),shadow)
            self.assertEqual(v.x[0x4b00+i//8],0xff^(1<<(i&7)) if promote else 0xff)
            self.assertEqual(pair(v,0x5c),0xc7b7)
            if not usb:
                self.assertEqual(mem(v,0x1480,4),[6 if dirbit else 7,0,h,l]);self.assertEqual(v.x[0x68],4)
            elif not flag:
                self.assertEqual(mem(v,0x5078 if dirbit else 0x5070,2),[l,h]);self.assertEqual(mem(v,0x5040,4),[0xa0,0xa1,0xa2,0xa3]);self.assertEqual(mem(v,0x4b0d,2),[0,255] if dirbit else [h,l])
            else:self.assertEqual(v.x[0x4b0c],4 if dirbit else 2)
            self.assertEqual(v.x[0x78e3],0x80)
            count+=1
        COUNTS['ready_context']=count
    def test_ready_gates(self):
        count=0
        for usb,e6,e5,us7b,us6b in itertools.product(range(2),(0,8,255),(0,1,128,255),(0,1,128,255),(0,1,128,255)):
            v=new({0x50e6:e6,0x50e5:e5,0x7b:us7b,0x6b:us6b},bits={0:usb});res=v.run(0x3c4f,stop=0x3c5f)
            ok=(e6==8 and e5&1) if usb else (us7b&1 and us6b&128)
            self.assertEqual(res[0],'stop' if ok else 'ret');self.assertEqual(v.writes,[]);count+=1
        COUNTS['ready_gates']=count
    def test_event_dispatch(self):
        count=0
        for ev,dirbit,usb,old in itertools.product(range(256),range(2),range(2),(0,0x55,0xff)):
            v=new({0x4b04:ev,0x50ec:old,0x82:old},bits={0:usb,2:dirbit,0x22:0})
            res=v.run(0xb9aa,stop=0x77bc)
            self.assertEqual(v.x[0x78e4],0x80)
            self.assertEqual(res[0],'stop' if ev&1 else 'ret')
            self.assertEqual(pair(v,0x5c),0x77bc if ev&1 else 0xd2c5)
            self.assertEqual(v.bit(0x22),ev&1)
            self.assertEqual(v.x[0x50ec],4 if ev&1 and not dirbit and usb else old)
            self.assertEqual(v.x[0x82],(old&0x3f)|0x40 if ev&1 and not dirbit and not usb else old)
            count+=1
        COUNTS['event_dispatch']=count
    def test_irq_to_dispatch(self):
        count=0
        for i,status,gate,oldmask in itertools.product(range(32),range(256),range(2),(0,0x55)):
            event=[0]*4;event[i//8]=1<<(i&7)
            x={0x7000:1,0x7018:2*gate,0x7096:status,0x7097:status^0xa5,0x4b04:0x80,0x4b05:0x90,0x78e4:0,**{0x634c+j:event[j] for j in range(4)},**{0x4b00+j:oldmask for j in range(4)}}
            v=new(x,{0xa8:0xff});self.assertEqual(v.run(0x7391)[0],'reti')
            self.assertEqual(mem(v,0x4b00,4),[oldmask|(e if gate else 0) for e in event]);self.assertEqual(mem(v,0x4b04,2),[status,status^0xa5] if gate else [0x80,0x90]);self.assertEqual(v.x[0x78e4],0x40 if gate else 0)
            if gate:
                self.assertEqual([a for a in v.reads if 0x634c<=a<=0x634f],list(range(0x634c,0x6350)))
                self.assertEqual(v.run(0xb9aa,stop=0x77bc)[0],'stop' if status&1 else 'ret')
            else:self.assertFalse(any(0x634c<=a<=0x634f for a in v.reads))
            self.assertFalse(any(0x634c<=a<=0x634f for a,_ in v.writes));count+=1
        COUNTS['irq_to_dispatch']=count
    def test_command_buffer_copy(self):
        count=0
        for seed,old,usb in itertools.product(range(256),(0,0x55,0xaa,0xff),range(2)):
            raw=[(seed+j*17)&255 for j in range(32)];x={0x7800:old,0x5028:seed,**{0x5340+j:a for j,a in enumerate(raw)}}
            v=new(x,{0xa8:0xff}, {0:usb});self.assertEqual(v.run(0x9d09,stop=0x9d40),('stop',0x9d40));self.assertEqual(mem(v,0x7900,32),raw[1:]+raw[:1]);self.assertEqual(v.x[0x3518],seed)
            self.assertEqual([a for p,a in v.writes if p==0x7800],[old|0x50,old&0xaf]);self.assertEqual(v.x[0x502b],0x80);count+=1
        COUNTS['command_buffer_copy']=count
    def test_fis_type_dispatch(self):
        count=0
        for v0 in range(256):
            v=new({0x7094:v0});ret=v.run(0x6fe1,stop=0x6ff3)
            self.assertEqual(ret[0],'stop' if v0==0x5f else 'ret')
            if v0==0x34:self.assertEqual(pair(v,0x6c),0xd883);self.assertEqual(v.x[0x4c06],0)
            elif v0!=0x5f:self.assertEqual(v.writes,[])
            v=new({0x7094:v0});
            if v0 in (0x34,0xa1):self.assertEqual(v.run(0xb48b,stop=0xb497,limit=20),('stop',0xb497))
            else:
                self.assertEqual(v.run(0xb48b,stop=0xb493),('stop',0xb493));self.assertEqual(v.run(0xb493,stop=0xb48b),('stop',0xb48b))
            count+=1
        COUNTS['fis_type_dispatch']=count
    def test_flush_staging_and_snapshot(self):
        count=0
        for status,ready,timeout in itertools.product(range(256),range(2),(0,1)):
            x={0x3513:3,0x7098:ready,0x3414:0x05,**{0x342c+j:(j*13+1)&255 for j in range(12)}}
            v=new(x,{0xa8:0xff});v.run(0xd349);self.assertEqual(pair(v,0x6c),0xdd9a);self.assertEqual(mem(v,0x342c,18),[0,0,0xea]+[0]*15);self.assertEqual(v.x[0x7e2d],0x2d)
            v.run(0xdd9a);self.assertEqual(pair(v,0x6c),0xb8d0);self.assertEqual(v.x[0x6302],0xea);self.assertEqual(v.x[0x6313],0x27)
            # Inject returned bytes only; this is not an ATA transaction or persistence test.
            v.x[0x630e]=status;v.x[0x6312]=3;v.x[0x7e2d]=timeout;v.run(0xb8d0)
            if ready:
                good=status&0xe1==0x40
                self.assertEqual(pair(v,0x6c),0xd883 if good else 0xcbad);self.assertEqual(v.x[0x3414],5 if good else 0x45)
            else:
                self.assertEqual(pair(v,0x6c),0xb8d0 if timeout else 0xcbad);self.assertEqual(v.x[0x3414],5 if timeout else 0x25)
            count+=1
        COUNTS['flush_staging_and_snapshot']=count

def main():
    global W2
    p=argparse.ArgumentParser();p.add_argument('baseline');p.add_argument('audit');p.add_argument('out',type=Path);a=p.parse_args();a.out.mkdir(parents=True,exist_ok=True)
    b=checked(load_image(a.baseline),BASELINE);assert b[0x10000:0x1fffc]==b[0x30000:0x3fffc];W2=b[0x10000:0x1df65];n=w2_nodes(W2,a.audit)
    addrs=set(range(0x6300,0x6388))|set(range(0x4b00,0x4b10))|set(range(0x7800,0x7820))|set(range(0x78e0,0x78e6))|set(range(0x7900,0x7909))|{0x7018,0x7094,0x7096,0x7097,0x704b,0x7043,0x342e}
    csvout(a.out/'target_refs.csv',['cpu','xdata','op','constant_A','anchor'],((hx(pc),hx(addr),op,'?' if val is None else f'{val:02X}',hx(anchor)) for pc,addr,op,val,anchor in local_xdata(W2,n) if addr in addrs))
    entries=[0x3c4f,0x3c5f,0x6d99,0x6fe1,0x7391,0x8a2e,0x8a86,0xa6da,0xa2da,0xa439,0x531a,0xb311,0xaeee,0xb5eb,0xb48b,0xb9aa,0xd349,0xd34c,0xdd9a,0xb8d0,0xc27d,0xcc8e,0xcbad,0xd883]
    csvout(a.out/'entry_refs.csv',['cpu','candidate_boundary','direct_incoming'],((hx(t),t in n,';'.join(hx(pc) for pc,(l,s,d) in sorted(n.items()) if d==t)) for t in entries))
    csvout(a.out/'event_literals.csv',['xdata','cpu','candidate_boundary'],((hx(addr),hx(m.start()),m.start() in n) for addr in range(0x634c,0x6350) for m in re.finditer(b'\x90'+addr.to_bytes(2,'big'),W2)))
    # IRAM byte 23 contains bit-address 19 (FUA candidate). Keep bit operations on bit 23 separate.
    dec=decoder(a.audit);rows=[]
    for pc in range(len(W2)-2):
        l,ins,t=dec(W2,pc)
        if re.search(r'(?<![#\w])0x23(?![\w])',ins) and not ins.startswith(('JB ','JNB ','JBC ','SETB ','CLR ','CPL ','MOV C,','MOV 0x23,C','ANL C','ORL C')):
            rows.append((hx(pc),ins,pc in n))
    csvout(a.out/'iram23_candidates.csv',['cpu','decoded_instruction','candidate_boundary'],rows)
    res=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests));summary={'baseline':BASELINE,'w2_nodes':len(n),'cases':COUNTS,'total_cases':sum(COUNTS.values()),'tests_run':res.testsRun,'tests_pass':res.wasSuccessful(),'physical_validation':False}
    (a.out/'summary.json').write_text(json.dumps(summary,indent=2,sort_keys=True)+'\n');return int(not res.wasSuccessful())
if __name__=='__main__':sys.exit(main())
