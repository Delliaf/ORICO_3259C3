#!/usr/bin/env python3
"""Validate research-only W2 annotation anchors against exact local baseline."""
import argparse
import csv
import io
from pathlib import Path
import tempfile
import zipfile
from w1_callback_interleave import ARCHIVE,BACKUP,RAW,need,sha
from w2_computed_replay import W2
from w2_irq_cfg import decoded

HEADER=['entry','scope','evidence','comment']
ENTRIES={0x03,0x13,0x3b,0x43,0x5a62,0x5a93,0x5ab9,0x5ae6,0x6e5d,0x7391,0x7ccd,0x8721,0x976a,0xa963,0xa979,0xab00,0xab1c,0xc96a,0xcf3e,0xcf52,0xdcd9,0xdce4,0xdcef}
REPORTS={'W2_IRQ_CFG.md','W2_IRQ_EVENTS.md','W2_COMPUTED_REPLAY.md','W2_CALLBACK_PREFIXES.md','W2_UART_CONTRACT.md','W2_CPU_OWNERSHIP.md','W2_COPY_IRQ_BOUNDARY.md','W2_UART_IRQ.md'}

def parse(data,starts):
    rd=csv.DictReader(io.StringIO(data),delimiter='\t');need(rd.fieldnames==HEADER,'header')
    seen=set()
    for r in rd:
        need(None not in r and all(r.values()),'row shape')
        pc=int(r['entry'],16);need(r['entry']==f'{pc:04X}' and pc in starts and pc not in seen,'entry boundary/duplicate')
        need(r['scope']=='MODEL_ONLY' and set(r['evidence'].split(';'))<=REPORTS and all(32<=ord(c)<127 for c in r['comment']),'scope/evidence')
        seen.add(pc)
    need(seen==ENTRIES,'entry inventory');return len(seen)

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('archive',type=Path);p.add_argument('backup',type=Path);p.add_argument('plan',type=Path);a=p.parse_args()
    need(sha(a.archive.read_bytes())==ARCHIVE and sha(a.backup.read_bytes())==BACKUP,'archive identity')
    with zipfile.ZipFile(a.backup) as z:
        raw=[z.read(n) for n in z.namelist() if n.endswith(('orico_spi_1.bin','orico_spi_2.bin'))];need(len(raw)==2 and raw[0]==raw[1] and sha(raw[0])==RAW and len(raw[0])==524288 and raw[0].startswith(z.read('orico_header.bin')),'baseline')
    code=raw[0][0x10000:0x1df65];need(code==raw[0][0x30000:0x3df65] and sha(code)==W2,'W2 identity')
    with tempfile.TemporaryDirectory() as td,zipfile.ZipFile(a.archive) as z:rows=decoded(z,code,Path(td))
    data=a.plan.read_text();n=parse(data,rows)
    for bad in (data.replace('MODEL_ONLY','PHYSICAL',1),data.replace('0003\t','0004\t',1),data+data.splitlines()[1]+'\n',data.replace('W2_IRQ_CFG.md','unknown.md',1)):
        try:parse(bad,rows)
        except ValueError:pass
        else:raise ValueError('negative accepted')
    print('W2_EVIDENCE_PLAN_PASS',n,'anchors; 4 negative controls; SHA256',sha(a.plan.read_bytes()))
if __name__=='__main__':main()
