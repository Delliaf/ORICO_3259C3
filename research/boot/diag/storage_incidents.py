"""Offline, bounded Windows System storage event correlation. No device I/O."""
from collections import Counter
from datetime import datetime, timedelta, timezone

SCHEMA = 'orico.diag.windows_storage.v1'
PROVIDERS = {
    'disk': {7:'disk_event_7',11:'controller_error',51:'buffered_io_error',
             153:'io_retry',157:'surprise_removal'},
    'uaspstor': {129:'reset_after_timeout'},
    'storahci': {129:'reset_after_timeout'},
    'stornvme': {129:'reset_after_timeout'},
    'iastora': {129:'reset_after_timeout'},
    'iastorac': {129:'reset_after_timeout'},
    'iastorvd': {129:'reset_after_timeout'},
    'microsoft-windows-storport': {129:'reset_after_timeout'},
    'ntfs': {55:'filesystem_corruption',98:'filesystem_check_required'},
    'microsoft-windows-ntfs': {55:'filesystem_corruption',98:'filesystem_check_required'},
}
MAX_PER_PROVIDER = 500
STATUSES = {'ok','no_events','truncated','unavailable'}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def uint(v, maxv):
    require(type(v) is int and 0 <= v <= maxv, 'invalid integer')
    return v


def utc(value):
    require(isinstance(value, str) and len(value)<=40, 'invalid timestamp')
    t = datetime.fromisoformat(value.replace('Z','+00:00'))
    require(t.utcoffset()==timedelta(0), 'UTC timestamp required')
    return t


def analyze(obj, gap_seconds=120):
    uint(gap_seconds, 3600)
    require(gap_seconds > 0, 'episode gap must be positive')
    require(isinstance(obj,dict) and obj.get('schema')==SCHEMA, 'unsupported schema')
    start,end=utc(obj['window_start_utc']),utc(obj['window_end_utc'])
    require(timedelta(0)<end-start<=timedelta(days=30), 'invalid window')
    queries=obj['queries']; events=obj['events']
    require(isinstance(queries,list) and len(queries)==len(PROVIDERS), 'incomplete query coverage')
    require(isinstance(events,list) and len(events)<=len(PROVIDERS)*MAX_PER_PROVIDER, 'too many events')
    coverage={}
    for q in queries:
        p=q['provider']
        require(isinstance(p,str) and p in PROVIDERS and p not in coverage, 'unexpected query provider')
        status=q['status']; count=uint(q['event_count'],MAX_PER_PROVIDER)
        require(status in STATUSES and
                ((status in ('no_events','unavailable') and count==0)
                 or (status=='ok' and 0<count<=MAX_PER_PROVIDER)
                 or (status=='truncated' and count==MAX_PER_PROVIDER)), 'inconsistent coverage')
        coverage[p]={'status':status,'event_count':count}
    seen=set(); parsed=[]; counts=Counter()
    for e in events:
        p=e['provider']; require(isinstance(p,str) and p in PROVIDERS,'unsupported event provider')
        eid=uint(e['event_id'],65535)
        require(eid in PROVIDERS[p],'unsupported event ID/provider pair')
        t=utc(e['utc']); require(start<=t<=end,'event outside query window')
        rid=uint(e['record_id'],(1<<64)-1)
        require(rid>0,'invalid System event record ID')
        require(rid not in seen,'duplicate System event record ID'); seen.add(rid)
        disk=e.get('disk_number'); port=e.get('raid_port')
        if disk is not None: uint(disk,65535)
        if port is not None: uint(port,65535)
        # Numeric labels are host-local observations; never infer SATA port, serial or LUN.
        parsed.append((t,rid,{'utc':t.isoformat(),'provider':p,'event_id':eid,
                    'kind':PROVIDERS[p][eid],'disk_number':disk,'raid_port':port}))
        counts[p]+=1
    require(all(counts[p]==q['event_count'] for p,q in coverage.items()),'query/event counts disagree')
    parsed.sort(key=lambda x:(x[0],x[1]))
    episodes=[]; current=[]; previous=None
    def episode(rows):
        kinds=Counter(r[2]['kind'] for r in rows)
        disks=sorted({r[2]['disk_number'] for r in rows if r[2]['disk_number'] is not None})
        removals=[r for r in rows if r[2]['kind']=='surprise_removal']
        timeouts=[r for r in rows if r[2]['kind'] in ('reset_after_timeout','io_retry')]
        removed_disks=sorted({r[2]['disk_number'] for r in removals if r[2]['disk_number'] is not None})
        lead=None if not removals or not timeouts else (removals[0][0]-timeouts[0][0]).total_seconds()
        return {'start_utc':rows[0][0].isoformat(),'end_utc':rows[-1][0].isoformat(),
                'events':len(rows),'kinds':dict(sorted(kinds.items())),
                'reported_disk_numbers':disks,
                'multiple_disk_numbers':len(disks)>1,
                'reported_removal_disk_numbers':removed_disks,
                'multiple_reported_disk_removals':len(removed_disks)>1,
                'removal_event_span_seconds':(removals[-1][0]-removals[0][0]).total_seconds() if removals else None,
                'reset_or_retry_and_removal_cooccurrence':bool(removals and timeouts),
                'first_timeout_or_retry_to_first_removal_seconds':lead,
                'timeline':[r[2] for r in rows]}
    for row in parsed:
        if previous is not None and (row[0]-previous).total_seconds()>gap_seconds:
            episodes.append(episode(current)); current=[]
        current.append(row); previous=row[0]
    if current: episodes.append(episode(current))
    return {'schema':'orico.diag.storage_incidents.v1',
            'window_start_utc':start.isoformat(),'window_end_utc':end.isoformat(),
            'coverage':coverage,
            'all_queries_complete':all(q['status'] in ('ok','no_events') for q in coverage.values()),
            'event_count':len(parsed),'episode_gap_seconds':gap_seconds,'episodes':episodes,
            'event_counts':dict(sorted(Counter(r[2]['kind'] for r in parsed).items())),
            'grouping':'adjacent UTC gaps, record ID tie-breaker; not causal linkage',
            'provenance':'imported_host_events_unverified',
            'event_log_retention_established':False,'orico_device_attribution_established':False,
            'same_device_across_reboots_established':False,'causality_established':False,
            'root_cause':'not established','live_authorized':False}
