import itertools
import unittest
import json
import tempfile
from pathlib import Path
import standard_storage as s
import orico_diagnostics as workbench

def vpd(code,payload):return bytes([0,code])+len(payload).to_bytes(2,'big')+payload
def rc(last,bs,wide=True,flags=0,exp=0):
    b=bytearray(32 if wide else 8)
    n=8 if wide else 4
    b[:n]=last.to_bytes(n,'big');b[n:n+4]=bs.to_bytes(4,'big')
    if wide:b[13]=exp;b[14]=flags
    return bytes(b)
def mode(pages,wide=True,bd=b''):
    h=8 if wide else 4;b=bytearray(h);n=h+len(bd)+len(pages)
    if wide:b[:2]=(n-2).to_bytes(2,'big');b[6:8]=len(bd).to_bytes(2,'big')
    else:b[0]=n-1;b[3]=len(bd)
    return bytes(b)+bd+pages
def bundle(**rows):return dict(schema='orico.diag.standard_bundle.v1',responses=[dict(kind=k,hex=v.hex()) for k,v in rows.items()])
class StandardStorage(unittest.TestCase):
    def test_capacity_matrix(self):
        for wide,bs,last in itertools.product((False,True),(512,4096,520,1,0xffffffff),(0,1,123,0xfffffffe,0xffffffff)):
            n=8 if wide else 4;f=s.decode('capacity16' if wide else 'capacity10',rc(last,bs,wide))['fields']
            self.assertEqual(f['capacity_bytes'],None if last==(1<<(8*n))-1 else (last+1)*bs)
        for exp,flags in itertools.product(range(16),range(256)):
            f=s.decode('capacity16',rc(7814037167,512,flags=flags,exp=exp))['fields']
            self.assertEqual(f['capacity_bytes'],4000787030016)
            self.assertEqual(f['physical_block_bytes'],512<<exp)
            self.assertEqual(f['lbpme'],bool(flags&128));self.assertEqual(f['lbprz'],bool(flags&64))
        self.assertIsNone(s.decode('capacity16',rc((1<<64)-1,512))['fields']['capacity_bytes'])
        with self.assertRaises(ValueError):s.decode('capacity10',rc(0,0,False))
    def test_rotation_all_values(self):
        for n in range(65536):
            f=s.decode('vpd_b1',vpd(0xb1,n.to_bytes(2,'big')+bytes(58)))['fields']
            self.assertEqual(f['classification'],'unknown' if n==0 else 'non_rotating' if n==1 else 'rotating' if 1025<=n<=65534 else 'reserved')
            self.assertEqual(f['rpm'],n if 1025<=n<=65534 else None)
    def test_mode_matrix(self):
        for wide,flag,enable,timer in itertools.product((False,True),range(256),(0,1),(0,1,6000,0xffffffff)):
            p=bytes([8,18,flag])+bytes(17)
            q=bytearray(40);q[:2]=bytes([0x9a,38]);q[3]=enable;q[8:12]=timer.to_bytes(4,'big')
            f=s.decode('mode10' if wide else 'mode6',mode(p+q,wide,bytes(8)))['fields']
            self.assertEqual(f['pages'][0]['wce'],bool(flag&4));self.assertEqual(f['pages'][0]['rcd'],bool(flag&1))
            self.assertEqual(f['pages'][1]['standby_z'],bool(enable));self.assertEqual(f['pages'][1]['standby_z_timer_raw'],timer)
        p=bytes([1,2,192,3,0x1c,10,8,6])+bytes(8)
        f=s.decode('mode10',mode(p))['fields']
        self.assertTrue(f['pages'][0]['awre']);self.assertTrue(f['pages'][1]['dexcpt'])
        for b in (mode(bytes([8,0])),mode(bytes([8,1,0])*2),mode(bytes([0x48,1,0,5,0])),mode(b'',bd=b'a')):
            with self.assertRaises(ValueError):s.decode('mode10',b)
    def test_sense_matrix(self):
        for fmt,key,ascq in itertools.product((0x70,0x71,0x72,0x73),range(16),range(256)):
            if fmt<=0x71:
                b=bytearray(18);b[0]=fmt;b[2]=key;b[7]=10;b[12]=0x24;b[13]=ascq
            else:b=bytes([fmt,key,0x24,ascq,0,0,0,0])
            f=s.decode('sense',bytes(b))['fields']
            self.assertEqual((f['sense_key'],f['ascq'],f['deferred']),(key,ascq,fmt in (0x71,0x73)))
        with self.assertRaises(ValueError):s.decode('sense',bytes.fromhex('7200000000000003000500'))
    def test_vpd_and_lun(self):
        for flags in range(256):
            f=s.decode('vpd_b2',vpd(0xb2,bytes([0,flags,2,0])))['fields']
            self.assertEqual(f['lbpu'],bool(flags&128))
        b=vpd(0x83,bytes([1,3,0,8])+b'PRIVATE!')
        self.assertNotIn('PRIVATE',json.dumps(s.decode('vpd83',b)))
        for method in range(4):
            for x in range(256):
                r=bytes([method<<6,x])+bytes(6)
                f=s.decode('report_luns',bytes.fromhex('0000000800000000')+r)['fields']
                self.assertEqual(f['addresses'][0]['simple_logical_lun'],x if method<2 else None)
        with self.assertRaises(ValueError):s.decode('vpd83',vpd(0x83,b'\x01\x03\x00\x08'))
    def test_all_truncations(self):
        fixtures={'inquiry':bytes([0,0,6,2,31])+bytes(31),
          'capacity10':rc(1,512,False),'capacity16':rc(1,512),'report_luns':bytes.fromhex('0000000800000000')+bytes(8),
          'mode6':mode(bytes([8,1,4]),False),'mode10':mode(bytes([8,1,4])),
          'sense':bytes.fromhex('7200000000000000'),'vpd00':vpd(0,bytes([0,128,131])),
          'vpd80':vpd(0x80,b'PRIVATE'),'vpd83':vpd(0x83,bytes([1,3,0,1,42])),
          'vpd_b0':vpd(0xb0,bytes(60)),'vpd_b1':vpd(0xb1,bytes(60)),'vpd_b2':vpd(0xb2,bytes(4))}
        self.assertEqual(set(fixtures),set(s.KINDS))
        for kind,b in fixtures.items():
            s.decode(kind,b)
            for i in range(len(b)):
                with self.assertRaises(ValueError):s.decode(kind,b[:i])
            with self.assertRaises(ValueError):s.decode(kind,b+b'\x00')
    def test_bundle_and_workbench(self):
        x=bundle(capacity10=rc(0xffffffff,512,False),capacity16=rc(7814037167,512),
            vpd_b2=vpd(0xb2,b'\0\x80\0\0'),vpd00=vpd(0,b'\0'))
        r=s.bundle(x)
        self.assertEqual(r['observed_disagreements'],['unmap_advertised_without_lbpme','observed_unadvertised_vpd_b2'])
        self.assertFalse(r['same_device_established'])
        for a,b in [(rc(1,512,False),rc(2,512)),(rc(1,512,False),rc(1,4096))]:
            self.assertTrue(s.bundle(bundle(capacity10=a,capacity16=b))['observed_disagreements'])
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/'bundle.json';p.write_text(json.dumps(x))
            self.assertEqual(workbench.analyze('standard',p)['analysis'],r)
        for raw in ('zz','a','00 0'):
            with self.assertRaises(ValueError):s.bundle(dict(schema=x['schema'],responses=[dict(kind='sense',hex=raw)]))
if __name__=='__main__':unittest.main()
