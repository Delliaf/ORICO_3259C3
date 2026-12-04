#!/usr/bin/env python3
"""Offline inventory and stock identity/configuration response replay; never opens devices."""
import argparse,collections,hashlib,itertools,json,re,subprocess,sys,tempfile,zipfile
from pathlib import Path
BASE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
def sha(b):return hashlib.sha256(b).hexdigest()
def run(root,backup,mp):
    for sub in ('phase2','phase10','research/tools'):sys.path.insert(0,str(root/sub))
    from audit import load
    import vm_w1
    assert sha(backup.read_bytes())=='81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311'
    raw=load(backup);assert len(raw)==524288 and sha(raw)==BASE
    w=raw[0x10000:0x1df65];assert w==raw[0x30000:0x3df65]
    src=Path(vm_w1.__file__).read_bytes();assert sha(src)=='814ff9bf97790a4d59a6b0d961480fb1e86f9b7c89acb8a20df93ce772f94c3e'
    a='            elif op==0x54:self.a &= b()';s=src.decode();assert s.count(a)==1
    s=s.replace(a,a+'\n            elif op==0x95:v=self.a-self.get(b())-self.c;self.a=v;self.c=int(v<0)\n            elif op==0xc5:a=b();v=self.get(a);self.put(a,self.a);self.a=v')
    ns={};exec(compile(s,'<local-vm>','exec'),ns);VM=ns['VM']
    counts=dict(chip_identity=0,chip_guard=0,vpd_config=0,vpd_routes=0,vpd_supported=0,power_current=0)
    for k,seed in itertools.product(range(256),range(4)):
        data=bytes((17*seed+i*31+k)&255 for i in range(4));x={0x35e0:0xf4,0x35e1:0xe7,0x7cff:k,**{0x34a5+i:b for i,b in enumerate(data)}}
        v=VM(w,x=x,d={0xa8:128,0x99:0x5a});assert v.run(0x6cd4)[0]=='ret'
        chip=(0x63,0x61,0x62,0x65)[k&3];want=bytes([0xf4,0xe7,0x15,0x2d,5,chip,3,0,0x35,0x36,0x30+(chip&15),0])+data
        assert bytes(v.x[0x3a00+i] for i in range(16))==want and v.writes==[(0x3a00+i,b) for i,b in enumerate(want)]+[(0x341c,0),(0x341d,16)] and v.get(0x41)==4 and v.get(0xa8)==128 and v.get(0x99)==0x5a
        counts['chip_identity']+=1
    for p,k in itertools.product((0x35e0,0x35e1),range(256)):
        x={0x35e0:0xf4,0x35e1:0xe7}
        if x[p]==k:continue
        x[p]=k;v=VM(w,x=x);assert v.run(0x6cd4,stop=0xccac)==('stop',0xccac) and not v.writes;counts['chip_guard']+=1
    routes={0:0x1ed8,0x80:0x1f23,0x83:0x1f8f,0xb0:0x1fd3,0xb1:0x208c,0xb2:0x2102,0xc1:0x212b,0xc3:0x1f9e}
    for page in range(256):
        v=VM(w,x={0x35e1:page});p=routes.get(page,0x2146);assert v.run(0x1e99,stop=p)==('stop',p) and v.writes==[(0x3a01,page)];counts['vpd_routes']+=1
    for port,n,seed in itertools.product((0,0x44,0x45,0xff),range(256),(0,173)):
        data=bytes((seed+17*i)&255 for i in range(72));x={0x35e0:1,0x35e1:0xc3,0x35e2:0,0x35e3:n,0x35e4:0,0x3457:0x44,0x3458:0x45,0x34f4:seed^255,**{0x34ac+i:b for i,b in enumerate(data)}}
        v=VM(w,x=x,d={0x40:port,0x44:0x44,0xa8:128,0x99:0x5a});assert v.run(0x82d0)[0]=='ret'
        want=bytes([0 if port<0x44 else 5 if port==0x44 else 13 if port==0x45 else 127,0xc3,0,0x53,0x30,seed^255,0,0])+data[:4]+bytes([0x42,0,0,0])+data[4:]
        # 83-byte payload + 4-byte header; the last three bytes of the 87-byte buffer remain zero.
        want=want.ljust(87,b'\0');assert bytes(v.x[0x3a00+i] for i in range(87))==want
        assert v.x[0x341c]==0 and v.x[0x341d]==min(n,87) and v.get(0x41)==4 and v.get(0xa8)==128 and v.get(0x99)==0x5a
        assert int.from_bytes(want[8:10],'big')==int.from_bytes(data[:2],'big') and int.from_bytes(want[10:12],'big')==int.from_bytes(data[2:4],'big') and want[64:84]==data[52:72]
        counts['vpd_config']+=1
    for port,n in itertools.product(range(256),(0,4,8,12,255)):
        v=VM(w,x={0x35e0:1,0x35e1:0,0x35e3:n,0x3457:0x44,0x3458:0x45},d={0x40:port,0x44:0x44});assert v.run(0x82d0)[0]=='ret'
        pages=[0,0x80,0x83,0xb0,0xb1,0xb2,0xc1,0xc3] if port<0x44 else [0,0x80,0x83,0xc1]
        assert v.x[0x3a03]==len(pages) and [v.x[0x3a04+i] for i in range(len(pages))]==pages and v.x[0x341d]==min(n,4+len(pages));counts['vpd_supported']+=1
    for flag,n,seed in itertools.product(range(256),(0,11,12,19,20,48,255),(0,173)):
        data=bytes((seed+31*i+flag)&255 for i in range(4));x={0x35df:0x5a,0x35e0:8,0x35e1:0x1a,0x35e2:0,0x35e6:0,0x35e7:n,0x35e8:0,0x3457:0x44,0x4c6d:flag,**{0x4c6e+i:b for i,b in enumerate(data)}}
        v=VM(w,x=x,d={0x40:0,0xa8:128,0x99:0x5a});assert v.run(0x292f)[0]=='ret'
        want=bytes([0,46,0,0,0,0,0,0,0x9a,0x26,0,flag&1,0,0,0,0])+data+bytes(28)
        assert bytes(v.x[0x3a00+i] for i in range(48))==want and v.x[0x341c]==0 and v.x[0x341d]==min(n,48) and v.get(0x41)==4 and v.get(0x99)==0x5a
        assert all(v.x[a]==x[a] for a in range(0x4c6d,0x4c72));counts['power_current']+=1
    table={};p=0x48f1
    while w[p:p+2]!=b'\0\0':
        key=w[p+2];assert key not in table;table[key]=int.from_bytes(w[p:p+2],'big');p+=3
    assert len(table)==28 and all(table[k]==t for k,t in ((0x12,0x4949),(0x5a,0x4966),(0xdf,0x49e4),(0xe0,0x49da)))
    assert sha(mp.read_bytes())=='50428e2cee33d85631c396e195954e18915a13be0028ad37327eaa78907a9bea'
    with zipfile.ZipFile(mp) as z,tempfile.TemporaryDirectory() as td:
        assert z.testzip() is None;b=z.read('JMFWUpdateDll.dll');assert sha(b)=='1d63cc6b5495799f19e579b69f690df4864258fda38e6bc1c73ddbe5fe6daccc'
        dll=Path(td)/'vendor.dll';dll.write_bytes(b);pe=subprocess.check_output(['objdump','-p',str(dll)],text=True)
        rv={int(k):int(a,16) for k,a in re.findall(r'\+base\[\s*(\d+)\]\s+([0-9a-f]{8}) Export RVA',pe)}
        names={int(k):n for k,n in re.findall(r'\+base\[\s*(\d+)\]\s+[0-9a-f]{4}\s+(JM_\w+)',pe)}
        assert set(rv)==set(names)==set(range(1,170))
        def dis(a,b):return subprocess.check_output(['objdump','-d','-Mintel',f'--start-address={a:#x}',f'--stop-address={b:#x}',str(dll)],text=True)
        def ins(a,token):assert re.search(f'{a:x}:'+r'[^\n]*'+re.escape(token),dis(a,a+15)),(hex(a),token)
        wrappers={44:(0x14ad0,0x10014aeb,0x10013be0,0x10013c36,0x100044f0),41:(0x14b00,0x10014b1b,0x10013c90,0x10013ce6,0x100044f0),42:(0x14b30,0x10014b4b,0x10013d40,0x10013d96,0x100044f0),43:(0x14b60,0x10014b7b,0x10013df0,0x10013e44,0x10003fc0)}
        for k,(rva,call,body,inner,helper) in wrappers.items():assert rv[k]==rva;ins(call,hex(body));ins(inner,hex(helper))
        for a,t in [(0x1000454d,'0x12'),(0x10004552,'0x1'),(0x10004557,'0xc3'),(0x1000455c,'0x1001e050'),(0x10004026,'0x5a'),(0x1000402b,'0x8'),(0x10004030,'0x1a'),(0x10004035,'0x1001e050'),(0x1001e249,'0xe0'),(0x1001e24e,'0xf4'),(0x1001e253,'0xe7'),(0x1001e258,'0x1001e050'),(0x1000ae76,'0x1001e1f0'),(0x10013c42,'[esp+0x14]'),(0x10013c48,'[esp+0x15]'),(0x10013cf2,'[esp+0x16]'),(0x10013cf8,'[esp+0x17]'),(0x10013da2,'[esp+0x4c]'),(0x10013db7,'[esp+0x5c]'),(0x10013e50,'[esp+0x17]'),(0x10013e77,'[esp+0x1c]'),(0x10013e8b,'[esp+0x1f]'),(0x10013e9a,'0x66666667')]:ins(a,t)
        inventory=[]
        for k,n in sorted(names.items()):
            intent='get-name' if n.startswith('JM_Get') else 'is-name' if n.startswith('JM_Is') else 'other'
            inventory.append({'ordinal':k,'name':n,'rva':f'{rv[k]:08X}','name_class':intent,'live_allowed':False})
    return {'baseline_sha256':BASE,'cases':counts,'total':sum(counts.values()),'export_count':len(inventory),'export_name_classes':dict(collections.Counter(x['name_class'] for x in inventory)),'exports':inventory,'w2_dispatch':{f'{k:02X}':f'{t:04X}' for k,t in table.items()},'vpd_routes':{f'{k:02X}':f'{t:04X}' for k,t in routes.items()},'verified_response_fields':{'chip_identity':{'length':16,'chip_id_offset':4,'variant_source':'7CFF&3','opaque_tail_source':'34A5..34A8'},'vpd_c3':{'full_length':87,'vid_offset':8,'pid_offset':10,'serial_offset':64,'serial_length':20,'host_allocation':84},'power_current':{'length':48,'enable_offset':11,'timer_be32_offset':16,'host_divisor':10}},'scope':'offline original response fragments and static host export/wrapper inventory; live whitelist empty'}
if __name__=='__main__':
    p=argparse.ArgumentParser();[p.add_argument(n,type=Path) for n in ('root','backup','mp','output')];a=p.parse_args();r=run(a.root,a.backup,a.mp);a.output.write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');print(r['cases'],r['total'],r['export_name_classes'])
