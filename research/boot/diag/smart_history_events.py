"""Offline correlation of two comparable reported ATA snapshots and selected System events."""
from collections import Counter
import smart_history
import storage_incidents as incidents

def correlate(first,second,event_report):
    history=smart_history.compare(first,second)
    log=incidents.analyze(event_report)
    eligible=history['comparison_gate']=='comparable_reported_observations'
    relation='comparison_not_eligible'
    events=None; counts=None; overlap=None
    if eligible:
        a,b=map(incidents.utc,history['reported_time_utc'])
        lo=incidents.utc(log['window_start_utc']);hi=incidents.utc(log['window_end_utc'])
        relation=('full_interval_reported' if lo<=a and b<=hi else
                  'disjoint' if hi<a or lo>b else 'partial_interval_reported')
        events=[e for group in log['episodes'] for e in group['timeline']
                if a<=incidents.utc(e['utc'])<=b]
        counts=dict(sorted(Counter(e['kind'] for e in events).items()))
        delta=history['reported_power_counters']['power_cycle_count']['numeric_difference']
        overlap=None if delta is None or relation=='disjoint' else bool(delta>0 and counts.get('surprise_removal',0))
    return {'schema':'orico.diag.smart_history_events.v1',
            'provenance':'saved_report_temporal_comparison_only','history':history,
            'interval_eligible':eligible,'event_window_relation':relation,
            'provider_coverage':log['coverage'],
            'all_provider_queries_complete_reported':log['all_queries_complete'],
            'event_count':None if events is None else len(events),
            'event_kind_counts':counts,'events_in_reported_interval':events,
            'power_cycle_increase_and_removal_cooccurrence':overlap,
            'absence_of_reported_events_does_not_prove_absence_of_failure':True,
            'same_device_attested':False,'same_host_attested':False,
            'clock_synchronization_attested':False,'event_log_retention_established':False,
            'physical_power_loss_established':False,'causality_established':False,
            'root_cause':'not established','live_authorized':False}
