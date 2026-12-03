#!/usr/bin/env python3
"""Additional sanitized inventories; no assumed MMIO semantics."""
import argparse, csv, re
from pathlib import Path
from w1_flow import decoder, analyze, csvwrite

def main():
    p=argparse.ArgumentParser();p.add_argument('audit_py');p.add_argument('bank0',type=Path);p.add_argument('bank1',type=Path);p.add_argument('out',type=Path);a=p.parse_args();dec=decoder(a.audit_py)
    for bank,inp in enumerate((a.bank0,a.bank1)):
        c=inp.read_bytes()[:-4];direct,nodes,edges,stops,states,seeds,extra=analyze(c,dec,bank)
        rows=[]
        for pc,(n,s,t) in sorted(nodes.items()):
            op=s.split()[0];args=s.partition(' ')[2].split(',');fields=[]
            # Opcode decoder represents branch destinations as 4-digit hex, direct/bit addresses as 2-digit hex.
            for i,arg in enumerate(args):
                if not re.fullmatch(r'/?0x[0-9A-F]{2}',arg):continue
                x=int(arg.lstrip('/'),16)
                bit=(op in ('JB','JNB','JBC','SETB','CLR','CPL') or (op in ('MOV','ANL','ORL') and 'C' in args))
                if x>=128:fields.append((x,'bit-address' if bit else 'direct-address',i))
            for x,kind,i in fields:rows.append((f'{pc:04X}',f'{x:02X}',kind,i,s,'direct-vector' if pc in direct else 'supplemental-candidate'))
        csvwrite(a.out/f'bank{bank}.sfr.csv',['offset','address','space','operand_index','instruction','tier'],rows)
        # DOT uses instruction-level edges, local-only output. Omit fallthrough to reduce volume.
        with (a.out/f'bank{bank}.dot').open('w') as f:
            f.write('digraph flow {\n')
            for p,t,k in sorted(edges):
                if k not in ('fallthrough','return-site'):f.write(f'  n{p:04X} -> n{t:04X} [label="{k}"];\n')
            f.write('}\n')
        print(bank,len(rows),'SFR/bit operand occurrences')
if __name__=='__main__':main()
