"""Offline time-window correlation; no device/host identity or cause inferred."""
from datetime import timedelta
from collections import Counter
import storage_incidents as incidents
import power_stage
from verify_report050 import inspect, require
from policy_observations import STOP_STATES

MARGIN_SECONDS=120

def correlate(report,events):
    # Reuse the strict selected-report and event contracts before correlation.
    if power_stage.matches_profile(report):
        checked=power_stage.inspect(report)
        scope='power_stage'
    else:
        checked=inspect(report,partial=report.get('state') in STOP_STATES)
        scope='standard_batch'
    log=incidents.analyze(events)
    start=incidents.utc(report['started_utc']);end=incidents.utc(report['finished_utc'])
    require(timedelta(0)<=end-start<=timedelta(days=1),'unsupported capture duration')
    lo=start-timedelta(seconds=MARGIN_SECONDS);hi=end+timedelta(seconds=MARGIN_SECONDS)
    win_start=incidents.utc(log['window_start_utc']);win_end=incidents.utc(log['window_end_utc'])
    coverage='complete_window_reported' if win_start<=lo and hi<=win_end else (
        'disjoint' if win_end<lo or win_start>hi else 'partial_window_reported')
    # UTC timestamps are paired with monotonic elapsed spans, not wire timing.
    # Refuse estimated step alignment on inconsistent wall-clock observations.
    spans=[];prev_end=start;aligned=True
    for step in report['steps']:
        t=incidents.utc(step['started_utc'])
        ns=step['host_end_ns']-step['host_start_ns']
        require(0<=ns<=86400*10**9,'unsupported step span')
        stop=t+timedelta(microseconds=ns/1000)
        if t<prev_end or t<start or stop>end:aligned=False
        prev_end=stop
        # The producer's labels have been checked for power-stage reports;
        # use ordinal and validated operation, not arbitrary supplied text.
        q=step.get('result',{})
        operation=q.get('operation') if isinstance(q,dict) else None
        spans.append((t,stop,operation))
    rows=[]
    for group in log['episodes']:
        for e in group['timeline']:
            t=incidents.utc(e['utc'])
            if not lo<=t<=hi:continue
            zone='before_capture' if t<start else 'after_capture' if t>end else 'during_capture'
            possible=[]
            if aligned:
                for i,(a,b,op) in enumerate(spans):
                    if a<=t<=b:
                        # Only expose an ordinal; never attach unknown/raw terminal metadata.
                        possible.append(i)
            rows.append({'utc':e['utc'],'provider':e['provider'],'event_id':e['event_id'],
                         'kind':e['kind'],'disk_number':e['disk_number'],'raid_port':e['raid_port'],
                         'capture_relation':zone,'estimated_step_ordinals':possible if aligned else None})
    counts=Counter(r['capture_relation'] for r in rows)
    return {'schema':'orico.diag.capture_event_overlap.v1',
            'provenance':'imported_report_timestamps_and_selected_host_events',
            'capture_scope':scope,'capture_complete':checked['complete'] if 'complete' in checked else True,
            'capture_start_utc':start.isoformat(),'capture_end_utc':end.isoformat(),
            'margin_seconds':MARGIN_SECONDS,'event_window_relation':coverage,
            'all_provider_queries_complete_reported':log['all_queries_complete'],
            'provider_coverage':log['coverage'],'selected_event_count':len(rows),
            'event_counts':{k:counts[k] for k in ('before_capture','during_capture','after_capture')},
            'step_estimate_available':aligned,'events':rows,
            'same_host_attested':False,'clock_synchronization_attested':False,
            'device_identity_attested':False,'event_log_retention_established':False,
            'actual_ioctl_overlap_proven':False,'causality_established':False,
            'root_cause':'not established','live_authorized':False}
