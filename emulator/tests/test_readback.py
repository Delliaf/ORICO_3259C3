import unittest
from dataclasses import replace
from emulator.runner import CpuSession
from emulator.hardware.bus import Bus,Region
from emulator.storage.ata import good,bad,no_link,UNC
from emulator.storage.readback import FD_RESPONSE,F7_RESPONSE,Descriptor,apply_payload

def endpoint(route,base,index,length,*,status=0x50,mode=2,writable=True):
    bus=Bus([Region(base,base+511,'packet'),
             Region(route.status,route.status,'status',reset=status,write_mask=0),
             Region(route.mode,route.mode,'mode',reset=mode,write_mask=0),
             Region(0xfc84,0xfc85,'length'),
             Region(route.staging,route.staging+511,'staging',write_mask=255 if writable else 0)])
    d=Descriptor(route.staging+2*index,base+32,2*length)
    bus.inject(((base+14,index),(base+15,length),(0xfc84,d.length&255),(0xfc85,d.length>>8)))
    cpu=CpuSession(b'\x00',route.end,bus=bus,service_readback=route.final_sfr)
    s=cpu.snapshot()
    ram=bytearray(s.iram);ram[0x1a:0x1c]=base.to_bytes(2,'big')
    regs=bytearray(s.sfr)
    regs[0x7c:0x80]=d.source.to_bytes(2,'little')+d.destination.to_bytes(2,'little')
    cpu.restore(replace(s,iram=bytes(ram),sfr=bytes(regs)))
    return cpu,d

class ReadbackTests(unittest.TestCase):
    def test_native_readonly_and_pointer_latches(self):
        for addr in (0xab,0xbb):
            code=bytes((0xe5,addr,0xf5,0xfc,0xe5,0xfc,0xf5,addr))
            with CpuSession(code) as c:
                self.assertEqual(c.step()['reason'],'unmodeled-sfr')
            with CpuSession(code,service_readback=addr) as c:
                s=c.snapshot();regs=bytearray(s.sfr);regs[addr-128]=0x76
                c.restore(replace(s,sfr=bytes(regs)))
                for _ in range(3):self.assertEqual(c.step()['reason'],'ok')
                self.assertEqual(c.state()['sfr'][0x60],0x76)
                s=c.snapshot()
                self.assertEqual(c.step()['reason'],'unmodeled-sfr')
                self.assertEqual(c.snapshot(),s)
                with CpuSession(code,service_readback=addr^0x10) as other:
                    with self.assertRaises(ValueError):other.restore(s)
    def test_payload_and_replay(self):
        result=good(bytes(range(256))*2)
        for route in (FD_RESPONSE,F7_RESPONSE):
            cpu,d=endpoint(route,0xd200,16,240)
            with cpu:
                s=cpu.snapshot()
                self.assertEqual(apply_payload(cpu,route,0xd200,d,result),480)
                self.assertEqual(bytes(cpu.bus.values[0xd220+i] for i in range(480)),result.data[32:])
                self.assertEqual(bytes(cpu.bus.values[route.staging+i] for i in range(512)),result.data)
                final=cpu.snapshot();cpu.restore(s)
                apply_payload(cpu,route,0xd200,d,result)
                self.assertEqual(cpu.snapshot(),final)
    def test_rejects_without_mutation(self):
        result=good(bytes(512))
        for index,length in ((0,241),(255,2)):
            cpu,d=endpoint(FD_RESPONSE,0xd400,index,length)
            with cpu:
                s=cpu.snapshot()
                with self.assertRaises(ValueError):apply_payload(cpu,FD_RESPONSE,0xd400,d,result)
                self.assertEqual(cpu.snapshot(),s)
        for kw in ({'status':0x51},{'mode':0},{'writable':False}):
            cpu,d=endpoint(F7_RESPONSE,0xd400,0,1,**kw)
            with cpu:
                s=cpu.snapshot()
                with self.assertRaises(ValueError):apply_payload(cpu,F7_RESPONSE,0xd400,d,result)
                self.assertEqual(cpu.snapshot(),s)
        cpu,d=endpoint(F7_RESPONSE,0xd400,0,1)
        with cpu:
            s=cpu.snapshot()
            for failed in (bad(UNC),no_link('timeout'),good(b'x')):
                with self.assertRaises(ValueError):apply_payload(cpu,F7_RESPONSE,0xd400,d,failed)
                self.assertEqual(cpu.snapshot(),s)
            with self.assertRaises(ValueError):apply_payload(cpu,F7_RESPONSE,0xd400,replace(d,length=4),result)
            self.assertEqual(cpu.snapshot(),s)
            cpu.bus.inject(((0xd40f,2),))
            s=cpu.snapshot()
            with self.assertRaises(ValueError):apply_payload(cpu,F7_RESPONSE,0xd400,d,result)
            self.assertEqual(cpu.snapshot(),s)
