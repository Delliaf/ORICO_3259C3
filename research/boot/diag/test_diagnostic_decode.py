#!/usr/bin/env python3
"""Synthetic offline tests; no device operations."""
import itertools,json
from diagnostic_decode import decode
def run():
    fixtures=[]
    for chip in (0x61,0x62,0x63,0x65):fixtures.append(('chip_identity',bytes([0xf4,0xe7,0x15,0x2d,5,chip])+bytes(10)))
    for page,n in ((0,12),(0x80,24),(0x83,56),(0xb0,64),(0xb1,64),(0xb2,8),(0xc1,12),(0xc3,87)):
        b=bytearray(n);b[1]=page;b[2:4]=(n-4).to_bytes(2,'big');b[4:]=bytes((17*i+31)&255 for i in range(n-4));fixtures.append(('vpd',bytes(b)))
    for enabled,n in itertools.product((0,1),(0,1,123,0x7fffffff,0x80000000,0xffffffff)):
        b=bytearray(48);b[1]=46;b[8:10]=b'\x9a\x26';b[11]=enabled;b[16:20]=n.to_bytes(4,'big');fixtures.append(('power_current',bytes(b)))
        signed=int.from_bytes(b[16:20],'big',signed=True);assert decode('power_current',bytes(b))['fields']['vendor_host_scaled_timer']==(int(signed/10) if enabled else 0)
    fixtures.extend([('fixed_pair',b'\x12\x34'),('saved_context',b'\xff')]);count=0
    for kind,b in fixtures:
        for n in range(len(b)+1):
            r=decode(kind,b[:n]);assert r['status']==('complete' if n==len(b) else 'truncated_header' if kind=='vpd' and n<4 else 'truncated');assert not r['live_allowed'];count+=1
        assert decode(kind,b+b'\0')['status']=='trailing_bytes';count+=1
    for page,n in ((0x80,24),(0x83,56),(0xc3,87)):
        b=bytearray(n);b[1]=page;b[2:4]=(n-4).to_bytes(2,'big');secret=b'PRIVATE_SERIAL_12345';p=64 if page==0xc3 else 4;b[p:p+len(secret)]=secret
        for size in range(n+1):
            r=json.dumps(decode('vpd',bytes(b[:size])));assert secret.decode() not in r and secret.hex() not in r;count+=1
    for kind,b in [('chip_identity',b'bad'),('vpd',b'\0\xb0\0\x01\0'),('power_current',b'\0\x01'),('bad',b''),('vpd',bytes(65540))]:
        try:decode(kind,b)
        except ValueError:count+=1
        else:raise AssertionError('expected rejection')
    return count
if __name__=='__main__':print('OFFLINE_DECODER_PASS',run())
