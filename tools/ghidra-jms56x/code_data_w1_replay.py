#!/usr/bin/env python3
"""Bounded W1 logger replay on pinned W01 VM; not independent hardware/stack proof."""
import argparse
import types
import zipfile
from pathlib import Path
import code_data_crossview as x


def run(archive, backup):
    views, graphs = x.members(archive, backup)
    with zipfile.ZipFile(archive) as z:
        src = z.read('phase10/vm_w1.py').decode()
    old = 'elif op==0x93:self.a=self.code[(self.dp+self.a)&65535]'
    x.need(src.count(old)==1, 'unexpected VM MOVC implementation')
    src = src.replace(old, 'elif op==0x93:self.code_reads.append((at,(self.dp+self.a)&65535));self.a=self.code[(self.dp+self.a)&65535]')
    vm = types.ModuleType('pinned_vm'); exec(compile(src,'pinned_vm','exec'),vm.__dict__)
    class Recorder(vm.VM):
        def __init__(self,*args,**kwargs):
            super().__init__(*args,**kwargs); self.code_reads=[]; self.tx=[]
        def bit(self,k):
            return 1 if k==0x99 else super().bit(k) # explicit synthetic ready
        def put(self,a,v):
            super().put(a,v)
            if a==0x99: self.tx.append(v&255)
    for label,gate_addr in [('W1b0',0xe7e4),('W1b1',0xd265)]:
        code,graph=views[label],graphs[label]
        spec=x.LOGGER[label][0]; report=x.logger_report(label,code,graph,*spec)
        entry,end,first,second=spec; cases=reads=writes=0
        for row in report['literal_contexts']:
            call=row['call']; wrapper=row['via_wrapper']; source=row['source']; end_addr=row['end_exclusive']
            stop=wrapper+3 if wrapper is not None else (call+3 if code[call]==0x12 else None)
            expected=[]; tx=[]
            for i in range(source,end_addr):
                expected.append((first,i))
                if code[i]:
                    expected.append((second,i)); tx.append(code[i])
                    if code[i]==10: tx.append(13)
            for bank in range(4):
                for ie in (5,0x85):
                    for gate in (0,1):
                        m=Recorder(code,x={gate_addr:gate},d={0xd0:bank*8,0xa8:ie})
                        status,_=m.run(call-4,stop=stop,limit=10000)
                        x.need(status==('ret' if stop is None else 'stop'),'return boundary')
                        x.need(m.code_reads==(expected if not gate else []),'CODE read trace')
                        x.need(m.tx==(tx if not gate else []),'UART write trace')
                        x.need(m.get(0xa8)==ie and m.get(0xd0)==bank*8,'IE/bank')
                        cases+=1;reads+=len(m.code_reads);writes+=len(m.tx)
        false_prefixes=report['unclassified_raw_matches']
        inside=sum(any(p<a+n and a<p for a,(n,_,_) in graph.items()) for p in false_prefixes)
        print('W1_CODE_LOGGER_PASS',label,'cases',cases,'reads',reads,'writes',writes,'raw_unclassified',len(false_prefixes),'inside_known_instruction',inside)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('archive',type=Path);p.add_argument('backup',type=Path);a=p.parse_args();run(a.archive,a.backup)
