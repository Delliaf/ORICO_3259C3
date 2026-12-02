#!/usr/bin/env python3
"""Synthetic XDATA trace of original W2 SPI PIO candidate; no device access."""
import argparse,hashlib,itertools,json,zipfile
from pathlib import Path
from vm_w1 import VM
BASE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
class Busy(dict):
    def __init__(self,x,busy):super().__init__(x);self.busy=busy
    def get(self,k,default=0):
        if k==0x714c:
            if self.busy:self.busy-=1;return 1
            return 0
        return super().get(k,default)
def main():
    ap=argparse.ArgumentParser();ap.add_argument('baseline',type=Path);ap.add_argument('out',type=Path);v=ap.parse_args()
    with zipfile.ZipFile(v.baseline) as z:
        names=[n for n in z.namelist() if n.endswith(('spi_1.bin','spi_2.bin'))];assert len(names)==2
        a,b=[z.read(n) for n in names];assert a==b and hashlib.sha256(a).hexdigest()==BASE
    code=a[0x10000:0x1df65];assert code==a[0x30000:0x3df65]
    count=0
    for a,busy,reply in itertools.product(range(256),(0,1,3,7),((0,0,0,0),(255,255,255,255),(0x12,0x34,0x56,0x78))):
        vm=VM(code,d={0xe0:a});vm.x=Busy(dict(zip(range(0x7150,0x7154),reply)),busy)
        assert vm.run(0xa22a)==('ret',0xa281)
        expected=[(0x3478,a),(0x3479,3),(0x7140,a)]+[(0x7140,0)]*3+[(0x7141,i) for i in range(4)]+[(0x714c,1)]+[(0x347a+i,r) for i,r in enumerate(reply)]
        assert vm.writes==expected,(vm.writes,expected)
        assert vm.reads.count(0x714c)==busy+1
        count+=1
    vm=VM(code,d={0xe0:0});vm.x=Busy({},100000)
    try:vm.run(0xa22a,limit=250)
    except ValueError as e:assert str(e).startswith('limit ')
    else:raise AssertionError('unexpected return')
    assert vm.writes[-1]==(0x714c,1) and not any(0x347a<=k<=0x347d for k,_ in vm.writes)
    result={'baseline_sha256':BASE,'entry_cpu':'A22A','cases':count,'permanent_busy_cases':1,'scope':'synthetic XDATA responses only; no physical SPI transaction; instruction-budget exhaustion is harness behavior, not firmware timeout'}
    v.out.write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(result)
if __name__=='__main__':main()
