"""Shared bounded historical report contract for immediate and saved results.

Checks explicit historical suite evidence, not execution authenticity, hardware
behavior, full G2 qualification or release authorization.
"""
def require(ok,msg):
    if not ok: raise ValueError(msg)

def flag(obj,key,value,scope):
    require(obj.get(key) is value,scope+': '+key)

def scope(obj,label,export=False):
    for key in ('hardware_validated','release_approved'):
        flag(obj,key,False,label)
    if export:flag(obj,'image_exported',False,label)

def structural(row,digest):
    s=row['structural']
    require(s['output_sha256']==digest and s['configuration_preserved'] is True and
            len(s['crc_after']['outer'])==10 and len(s['crc_after']['inner'])==2,
            'historical identity/checksums')

def validate(name,result,digest,modules):
    scope(result,'historical top level',name=='joint-exp05')
    require(type(result.get('schema')) is int and result['schema']==1,'historical schema')
    if name=='joint-exp05':
        require(result['experiment']=='W08_cross_complete' and result['image_sha256']==digest
                and set(result['stages'])=={'cross_window','historical','current'},'joint identity/stages')
        flag(result,'historical_gates_completed',True,'joint')
        for label,row in result['stages'].items():
            scope(row,label,True);structural(row,digest)
        a,b,c=(result['stages'][k] for k in ('cross_window','historical','current'))
        for label in ('startup_abi15','c09b_abi15'):
            flag(a[label],'identical_results',True,label)
        flag(b,'joint_historical_gates_completed',True,'joint historical')
        for label in ('abi9','abi14'):
            flag(b[label],'identical_results',True,label)
        flag(b['parking'],'registered_w1_exception',True,'joint parking')
        flag(c['foreground_abi15'],'identical_results',True,'joint foreground')
        require(c['ucsim_w1']['candidate_cases']==768 and c['ucsim_w1']['original_cases']==768,
                'joint historical W1 evidence incomplete')
        return
    require(name in ('classic-exp05','hybrid-exp05'),'unsupported historical profile')
    mode='nas-classic' if name=='classic-exp05' else 'nas-hybrid'
    require(set(result['profiles'])=={mode},'historical profile inventory')
    require(result['native']=={'state':'blocked','standalone_native':False,'output_created':False},
            'historical Native scope')
    row=result['profiles'][mode];scope(row,mode);structural(row,digest)
    require(row['mode']==mode and row['profile']=='exp05','historical profile identity')
    for key,value in (('reproducible_repack',True),('research_only',True),
                      ('standalone_native',False),('local_output_requested',False)):
        flag(row,key,value,mode)
    q=row['qualification'];scope(q,'historical qualification',True)
    require(q['in_memory_image_sha256']==digest and q['configuration_preserved'] is True and
            q['outer_crc_count']==10 and q['inner_checksum_count']==2 and
            q['selected_native_modules']==list(modules) and q['status']=='hypothesis-not-approved',
            'historical qualification identity/scope')
    for key in ('historical_abi14','current_emulator'):
        flag(row[key],'identical_results',True,key)
    for key in ('state_match_except_steps','caller_negative_view_rejected'):
        flag(row['placement_regression'],key,True,'placement')
    flag(q['parking_regression'],'repeat_native_reports_identical',True,'parking')
    flag(q['session_regression'],'identical_results',True,'session')
    flag(q['w03_regression'],'synthetic_capacity_check_passed',True,'W03')
    flag(q['w04_regression'],'full_state_bus_match',True,'W04')
    flag(q['w03_regression'],'capacity_table_freshness_proven',False,'W03 scope')
    flag(q['w04_regression'],'physical_durability_proven',False,'W04 scope')
