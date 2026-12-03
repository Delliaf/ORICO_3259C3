"""Offline timing decomposition of validated standard metadata captures."""
import math
import statistics
from verify_report050 import inspect, require
from policy_observations import STOP_STATES
from trial050 import standard_batch as std

def ms(value):
    require(type(value) in (float,int) and math.isfinite(value) and 0<=value<=86400000,
            'invalid reported duration')
    return value

def stats(rows):
    if not rows:return None
    def describe(key):
        values=[r[key] for r in rows]
        return {'min':round(min(values),3),'median':round(statistics.median(values),3),
                'max':round(max(values),3),'total':round(sum(values),3)}
    return {'count':len(rows),'ioctl_ms':describe('ioctl_ms'),
            'step_ms':describe('step_ms'),'outside_ioctl_ms':describe('outside_ioctl_ms')}

def analyze(report):
    partial=report.get('state') in STOP_STATES
    verified=inspect(report,partial=partial)
    steps=report['steps'][4:-1] if partial else report['steps'][4:]
    count=verified['successful_prefix_queries'] if partial else verified['scsi_queries']
    require(len(steps)==count,'prefix length')
    rows=[]
    for step in steps:
        q=step['result']
        ioctl=ms(q['duration_ms']);elapsed=ms(step['elapsed_ms'])
        # Nested measurements rounded independently to .001 ms. Do not
        # attribute the difference solely to process startup.
        require(ioctl<=elapsed+0.002,'SCSI duration exceeds step duration')
        span=(step['host_end_ns']-step['host_start_ns'])/1000000
        require(elapsed<=span+0.002,'step duration exceeds enclosing host interval')
        row={'operation':q['operation'],'status':'good' if q['scsi_status']==0 else 'expected_rejection',
             'ioctl_ms':ioctl,'step_ms':elapsed,
             'outside_ioctl_ms':round(max(0,elapsed-ioctl),3),
             'slow_reported_ioctl':ioctl>=1000}
        if q['operation'] in std.MODE_OPS:
            width,page,pc=std.MODE_OPS[q['operation']]
            row.update(mode_width=width,mode_page=f'{page:02X}',page_control=pc)
        rows.append(row)
    good=[r for r in rows if r['status']=='good']
    fast=[r for r in rows if r['status']=='expected_rejection' and not r['slow_reported_ioctl']]
    slow=[r for r in rows if r['status']=='expected_rejection' and r['slow_reported_ioctl']]
    groups=[]
    for width in (6,10):
        for page in std.PAGE_CODES:
            found=[r for r in rows if r.get('mode_width')==width and r.get('mode_page')==f'{page:02X}' and r['status']=='expected_rejection']
            if found:
                groups.append({'width':width,'page':f'{page:02X}',
                               'observed_controls':[r['page_control'] for r in found],
                               'slow_controls':[r['page_control'] for r in found if r['slow_reported_ioctl']],
                               'stats':stats(found)})
    return {'schema':'orico.diag.standard_batch.timing.v1','provenance':'validated_reported_host_durations_only',
            'complete':not partial,'terminal_operation':verified.get('terminal_operation'),
            'terminal_timing_included':False,'rows':rows,'slow_threshold_ms':1000,
            'good':stats(good),'fast_rejection':stats(fast),'slow_rejection':stats(slow),
            'all_accepted_prefix':stats(rows),'rejected_mode_groups':groups,
            'outside_ioctl_is_not_only_process_startup':True,
            'device_execution_time_attested':False,'driver_firmware_attribution_established':False,
            'cause_established':False,'live_authorized':False}
