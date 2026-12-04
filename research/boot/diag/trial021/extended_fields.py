"""Experimental fixed read-only host requests. No generic address entry or flash writes.
D000-EFFF is observed W2 image alias/content, not W1 runtime RAM.
FA is the vendor backup carrier, including SPI WRDI in the reconstructed implementation.
"""
import hashlib
W1_FIELDS={f'w1_block_{a:04x}':(a,64) for a in range(0xd000,0xf000,64)}
W1_ORDER=('w1_block_d240','w1_block_e7c0')+tuple(k for k in W1_FIELDS if k not in ('w1_block_d240','w1_block_e7c0'))
FLASH_FIELDS={f'flash_block_{a:06x}':(a,0x8000) for a in range(0,0x80000,0x8000)}
# Original W2 normal repeated reads, not a proof of no hardware side effects.
MMIO_FIELDS={'mmio_variant':(0x7cff,1),'mmio_service_pair':(0x7058,2),'mmio_usb_transfer':(0x7026,1),'mmio_usb_drain':(0x50e2,1),'mmio_spi_busy':(0x714c,1)}
MMIO_EVIDENCE={'mmio_variant':'W2 6CFB/6D4C (E0)', 'mmio_service_pair':'W2 0D79..0D95 (vendor fixed response)', 'mmio_usb_transfer':'W2 5221/659E (poll)', 'mmio_usb_drain':'W2 B4A8/B994 (poll)', 'mmio_spi_busy':'W2 DEDE (poll)'}
FIELDS={**W1_FIELDS,**FLASH_FIELDS,**MMIO_FIELDS}
def command(name):
    a,n=FIELDS[name]
    # FA address at CDB[8:11]; FD address at CDB[6:8]. Verified original 0EDC and DLL 1001E3C0.
    if name in FLASH_FIELDS:return b'\xdf\x10'+n.to_bytes(3,'big')+b'\0\0\0'+a.to_bytes(3,'big')+b'\xfa',n
    return b'\xdf\x10'+n.to_bytes(3,'big')+b'\0'+a.to_bytes(2,'big')+b'\0\0\0\xfd',n

def decode(name,b):
    a,n=FIELDS[name];return {'length':len(b),'layout_ok':len(b)==n,'address':f'{a:06X}' if name in FLASH_FIELDS else f'{a:04X}',**({'owner_local_hex':b.hex()} if len(b)==n else {})}

def split_response(name,r):
    a,n=FIELDS[name];addr=f'{a:06X}' if name in FLASH_FIELDS else f'{a:04X}'
    try:b=bytes.fromhex(r.get('owner_local_hex',''))
    except (ValueError,TypeError):b=b''
    if r.get('length')!=n or r.get('address')!=addr or r.get('layout_ok') is not True or len(b)!=n:return {'layout_ok':False,'address':addr,'length':r.get('length')},None
    return {'layout_ok':True,'address':addr,'length':n,'sha256':hashlib.sha256(b).hexdigest(),'zero_count':b.count(0),'ff_count':b.count(255),'a5_count':b.count(0xa5),'payload_owner_local':True,'selected_fields':({'raw_hex':b.hex(),'evidence':MMIO_EVIDENCE[name],'physical_side_effects':'unknown','atomic':False} if name in MMIO_FIELDS else {})},b

def verify_anchor(scsi):
    q=scsi('xd_config_identity')
    if not q.get('ok'):return False
    d=q['data'];r=d.get('response',{})
    return d.get('scsi_status')==0 and d.get('captured_length')==4 and r.get('layout_ok') and (r.get('configured_vid'),r.get('configured_pid'))==('152d','0561')

def capture(scsi,report,save,sleep,output=print):
    """Fixed MMIO samples, two flash backups, two W2 image-view passes. Stop on first anomaly."""
    m=report['extended_capture']={'schema':'orico.extended.v1','atomic':False,'flash_size_assumption':0x80000,'w1_mapping_verified':False,'d000_efff_prior_observation':'matches original W2 image at 1D000/3D000, not W1 RAM','mmio_experimental':True,'stages':[]};save()
    for group,order in [('mmio',tuple(MMIO_FIELDS)),('flash',tuple(FLASH_FIELDS)),('w2_image_candidate',W1_ORDER)]:
        st={'group':group,'passes':[],'complete':False};m['stages'].append(st);save()
        for p in range(2):
            record={'pass':p,'blocks':[],'complete':False};st['passes'].append(record);save()
            for k in order:
                q=scsi(k)
                if not q.get('ok'):return 'stopped_extended_transport_error'
                d=q['data'];r=d.get('response',{});n=FIELDS[k][1]
                if d.get('scsi_status')!=0:return 'stopped_extended_scsi_error'
                if d.get('captured_length')!=n or d.get('driver_transfer_length',n)!=n or not r.get('layout_ok'):return 'stopped_extended_invalid_response'
                record['blocks'].append({k2:r[k2] for k2 in ('address','length','sha256','zero_count','ff_count','a5_count','selected_fields')});save()
                if group=='mmio' and k=='mmio_variant' and int(r['selected_fields']['raw_hex'],16)&3!=3:return 'stopped_mmio_variant_mismatch'
                if group=='flash' and k==order[0] and any(r[x]==n for x in ('zero_count','ff_count','a5_count')):return 'stopped_flash_uniform_first_block'
                if group=='flash' and len(record['blocks'])==2 and record['blocks'][0]['sha256']==record['blocks'][1]['sha256']:return 'stopped_flash_repeated_first_block'
                output(f'    {group} pass {p+1}/2: {len(record["blocks"])}/{len(order)} ({r["address"]})',flush=True);sleep(.02)
            if not verify_anchor(scsi):return 'stopped_extended_anchor_mismatch'
            record['complete']=True;save()
        x,y=st['passes'];st['different_blocks']=[a['address'] for a,b in zip(x['blocks'],y['blocks']) if a['sha256']!=b['sha256']];st['complete']=True;save()
        # Flash should be stable on this rig. Do not silently treat unstable data as a backup.
        if group=='flash' and st['different_blocks']:return 'stopped_flash_pass_mismatch'
    return 'complete'
