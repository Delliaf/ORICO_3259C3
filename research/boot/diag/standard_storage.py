"""Standard storage response parsers. Offline only; no request generation or device I/O."""
import re

KINDS=('inquiry','capacity10','capacity16','report_luns','mode6','mode10',
       'sense','vpd00','vpd80','vpd83','vpd_b0','vpd_b1','vpd_b2')
MAX=65539

def require(ok, msg):
    if not ok: raise ValueError(msg)

def be(b): return int.from_bytes(b,'big')

def rotation(n):
    return {'reported_rate':n,'classification':'unknown' if n==0 else
        'non_rotating' if n==1 else 'rotating' if 0x401<=n<=0xfffe else 'reserved',
        'rpm':n if 0x401<=n<=0xfffe else None}

def capacity(b, wide):
    require(len(b)==(32 if wide else 8),'invalid capacity length')
    n=8 if wide else 4
    last=be(b[:n]); size=be(b[n:n+4])
    require(size>0,'zero logical block size')
    saturated=last==((1<<(8*n))-1)
    f={'last_lba':last,'logical_block_bytes':size,'capacity_saturated':saturated,
       'block_count':None if saturated else last+1,
       'capacity_bytes':None if saturated else (last+1)*size}
    if wide:
        exp=b[13]&15
        f.update(physical_block_bytes=size*(1<<exp),lbppbe=exp,
          lbpme=bool(b[14]&128),lbprz=bool(b[14]&64),
          lowest_aligned_lba=be(b[14:16])&0x3fff,
          protection_enabled=bool(b[12]&1))
    return f

def mode(b,wide):
    h=8 if wide else 4
    require(len(b)>=h,'short mode header')
    total=be(b[:2])+2 if wide else b[0]+1
    require(total==len(b),'mode data length mismatch')
    bd=be(b[6:8]) if wide else b[3]
    long_lba=wide and bool(b[4]&1)
    require(bd%(16 if long_lba else 8)==0 and h+bd<=total,'bad block descriptors')
    pos=h+bd; pages=[]; seen=set()
    while pos<total:
        require(pos+2<=total,'short mode page')
        tag=b[pos]; code=tag&63; spf=bool(tag&64); ph=4 if spf else 2
        require(pos+ph<=total,'short subpage header')
        sub=b[pos+1] if spf else 0
        n=be(b[pos+2:pos+4]) if spf else b[pos+1]
        end=pos+ph+n
        require(end<=total and (code,sub) not in seen,'bad or repeated mode page')
        seen.add((code,sub))
        p=b[pos:end]
        r={'page_code':code,'subpage':sub,'saveable_reported':bool(tag&128),'payload_length':n}
        if not spf and code==8:
            require(n>=1,'short caching page')
            r.update(wce=bool(p[2]&4),rcd=bool(p[2]&1))
        elif not spf and code==0x1a:
            require(n>=10,'short power page')
            r.update(standby_z=bool(p[3]&1),standby_z_timer_raw=be(p[8:12]))
        elif not spf and code==0x1c:
            require(n>=10,'short informational exceptions page')
            r.update(dexcpt=bool(p[2]&8),mrie=p[3]&15,
                     interval_timer_raw=be(p[4:8]),report_count=be(p[8:12]))
        elif not spf and code==1:
            require(n>=2,'short error recovery page')
            r.update(awre=bool(p[2]&128),arre=bool(p[2]&64),read_retry_count=p[3])
        pages.append(r);pos=end
    return {'header_write_protected':bool(b[3 if wide else 2]&128),
            'block_descriptor_count':bd//(16 if long_lba else 8),'pages':pages,
            'page_control_known':False}

def sense(b):
    require(len(b)>=8,'short sense header')
    rc=b[0]&127
    require(rc in (0x70,0x71,0x72,0x73),'unsupported sense format')
    n=8+b[7]
    require(n==len(b),'sense length mismatch')
    if rc in (0x70,0x71):
        require(n>=14,'short fixed sense fields')
        key=b[2]&15;asc=b[12];ascq=b[13]
        count=None
    else:
        key=b[1]&15;asc=b[2];ascq=b[3];pos=8;count=0
        while pos<n:
            require(pos+2<=n,'short sense descriptor')
            pos+=2+b[pos+1]
            require(pos<=n,'sense descriptor exceeds response')
            count+=1
    return {'response_code':rc,'deferred':rc in (0x71,0x73),'sense_key':key,
            'asc':asc,'ascq':ascq,'descriptor_count':count}

def vpd(kind,b):
    code=int(kind[4:] if kind.startswith('vpd_') else kind[3:],16)
    require(len(b)>=4 and b[1]==code and be(b[2:4])+4==len(b),'VPD length/page mismatch')
    f={'page_code':code,'peripheral_type':b[0]&31}
    if code==0:
        require(len(set(b[4:]))==len(b[4:]),'duplicate advertised page')
        f['advertised_pages']=list(b[4:])
    elif code==0x80:
        f['identifier']='[redacted]'
    elif code==0x83:
        pos=4; descriptors=[]
        while pos<len(b):
            require(pos+4<=len(b),'short identifier descriptor')
            end=pos+4+b[pos+3]
            require(end<=len(b),'identifier descriptor exceeds page')
            descriptors.append({'code_set':b[pos]&15,'association':(b[pos+1]>>4)&3,
              'identifier_type':b[pos+1]&15,'length':b[pos+3]})
            pos=end
        f['descriptors']=descriptors
    elif code==0xb0:
        require(len(b)>=36,'short block limits')
        f.update(optimal_transfer_granularity=be(b[6:8]),max_transfer_blocks=be(b[8:12]),
                 optimal_transfer_blocks=be(b[12:16]),max_unmap_lba_count=be(b[20:24]),
                 max_unmap_descriptors=be(b[24:28]),optimal_unmap_granularity=be(b[28:32]))
    elif code==0xb1:
        require(len(b)>=8,'short block characteristics')
        f.update(rotation(be(b[4:6])))
    elif code==0xb2:
        require(len(b)>=8,'short provisioning page')
        f.update(lbpu=bool(b[5]&128),lbpws=bool(b[5]&64),lbpws10=bool(b[5]&32),
                 provisioning_type=b[6]&7)
    return f

def decode(kind,b):
    require(kind in KINDS and isinstance(b,bytes) and len(b)<=MAX,'unsupported kind/size')
    if kind=='inquiry':
        require(len(b)>=36 and len(b)==b[4]+5,'inquiry length mismatch')
        f={'peripheral_type':b[0]&31,'qualifier':b[0]>>5,'removable':bool(b[1]&128),
           'version':b[2],'response_format':b[3]&15,'command_queue':bool(b[7]&2),
           'identification_strings':'[redacted]'}
    elif kind in ('capacity10','capacity16'): f=capacity(b,kind=='capacity16')
    elif kind in ('mode6','mode10'): f=mode(b,kind=='mode10')
    elif kind=='sense': f=sense(b)
    elif kind=='report_luns':
        require(len(b)>=8 and be(b[:4])==len(b)-8 and (len(b)-8)%8==0,'bad LUN list length')
        rows=[]
        for p in range(8,len(b),8):
            v=b[p:p+8]; method=v[0]>>6
            # Only simple bus-zero peripheral or flat-space addresses are decoded.
            lun=(v[1] if method==0 and v[0]==0 else ((v[0]&63)<<8)|v[1] if method==1 else None)
            if any(v[2:]): lun=None
            rows.append({'address_method':method,'simple_logical_lun':lun})
        f={'lun_entries':len(rows),'addresses':rows}
    else: f=vpd(kind,b)
    return {'schema':'orico.diag.standard_response.v1','kind':kind,'fields':f,
            'provenance':'offline_unverified_response','live_authorized':False,
            'physical_device_attested':False}

def bundle(obj):
    require(isinstance(obj,dict) and obj.get('schema')=='orico.diag.standard_bundle.v1','invalid bundle')
    rows=obj.get('responses')
    require(isinstance(rows,list) and 1<=len(rows)<=64,'invalid response count')
    result={}; errors=[]
    for row in rows:
        kind=row['kind']
        require(kind in KINDS and kind not in result,'unknown or duplicate response kind')
        raw=row['hex']
        require(isinstance(raw,str) and len(raw)<=2*MAX and len(raw)%2==0 and re.fullmatch('[0-9a-fA-F]*',raw) is not None,'invalid response hex')
        result[kind]=decode(kind,bytes.fromhex(raw))['fields']
    a=result.get('capacity10'); b=result.get('capacity16')
    if a and b:
        if a['logical_block_bytes']!=b['logical_block_bytes']:errors.append('capacity_block_size_disagreement')
        if a['block_count'] is not None and b['block_count'] is not None and a['block_count']!=b['block_count']:
            errors.append('capacity_count_disagreement')
    if b and result.get('vpd_b2',{}).get('lbpu') is True and not b['lbpme']:
        errors.append('unmap_advertised_without_lbpme')
    if 'vpd00' in result:
        advertised=set(result['vpd00']['advertised_pages'])
        for key in ('vpd80','vpd83','vpd_b0','vpd_b1','vpd_b2'):
            if key in result and result[key]['page_code'] not in advertised:
                errors.append('observed_unadvertised_'+key)
    return {'schema':'orico.diag.standard_bundle.result.v1','responses':result,
            'observed_disagreements':errors,'same_device_established':False,
            'root_cause':'not established','live_authorized':False}
