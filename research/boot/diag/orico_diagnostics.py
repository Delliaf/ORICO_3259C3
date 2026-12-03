#!/usr/bin/env python3
"""ORICO Diagnostics offline workbench: local files only, no device transport."""
import argparse
import json
import os
import stat
from pathlib import Path, PureWindowsPath
import diagnostic_decode as responses
import diag_session as sessions
import uart_timing as timing
import trace_adapters as traces
import bench_evidence as bench
import power_report as power
import storage_incidents as incidents
import standard_storage as standard
import smart_report as smart
import batch_policy as batch
import verify_report050 as batch_verify
import policy_observations as evidence
import report_timing as batch_timing
import power_stage as stage
import capture_events
import media_evidence as media
import smart_media_compare as smart_media
import smart_history
import smart_history_events

MODES = ('session', 'response', 'timing', 'native', 'uart', 'bench', 'flash', 'power', 'incidents', 'standard', 'smart', 'batch', 'batch-partial', 'policy-evidence', 'batch-timing', 'power-stage', 'capture-events', 'media-evidence', 'smart-history-events')
LIMITS = {'session': 8<<20, 'response': 65539, 'timing': 4<<20,
          'native': 32<<20, 'uart': 65536, 'bench': 1<<20, 'flash': bench.FLASH_SIZE, 'power': 1<<20, 'incidents': 4<<20, 'standard': 4<<20, 'smart': 4<<20, 'batch': 1<<20, 'batch-partial': 1<<20, 'policy-evidence': 1<<20, 'batch-timing': 1<<20, 'power-stage': 1<<20, 'capture-events': 1<<20, 'media-evidence': 1<<20, 'smart-history-events': 4<<20}


def local_path(name):
    p = Path(name)
    s = str(name).replace('/', '\\')
    if s.startswith('\\\\') or (os.name == 'nt' and any(
            PureWindowsPath(part).is_reserved() or ':' in part
            for part in p.parts[1 if p.drive else 0:])):
        raise ValueError('unsupported file path')
    return p


def read_local(name, limit):
    p = local_path(name)
    st = p.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
        raise ValueError('regular bounded file required')
    with p.open('rb') as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
            raise ValueError('regular bounded file required')
        raw = f.read(limit + 1)
    if len(raw) > limit:
        raise ValueError('file size limit exceeded')
    return raw


def load_json(raw):
    def pairs(items):
        obj = {}
        for k, v in items:
            if k in obj:
                raise ValueError('duplicate JSON key')
            obj[k] = v
        return obj
    def reject(_):
        raise ValueError('nonfinite JSON value')
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=reject)


def analyze(mode, source, kind='vpd', catalog=None, spans=None):
    if mode not in MODES:
        raise ValueError('unknown analysis mode')
    raw = read_local(source, LIMITS[mode])
    if mode == 'smart-history-events':
        if not catalog or not spans:
            raise ValueError('two SMART reports and one Windows event report required')
        result = smart_history_events.correlate(load_json(raw),load_json(read_local(catalog,LIMITS['smart'])),load_json(read_local(spans,LIMITS['incidents'])))
        human = 'Saved SMART history and selected Windows event interval'
    elif mode == 'media-evidence':
        if spans:
            raise ValueError('media evidence does not take timestamp spans')
        obj = load_json(raw)
        result = media.compare(obj,load_json(read_local(catalog,LIMITS[mode]))) if catalog else media.extract(obj)
        human = 'Selected media evidence: capacity, rotation and provisioning'
    elif mode == 'capture-events':
        if not catalog or spans:
            raise ValueError('capture-events requires a capture and one Windows event report')
        result = capture_events.correlate(load_json(raw),load_json(read_local(catalog,LIMITS['incidents'])))
        human = f"Capture/event time-window overlap: {result['selected_event_count']} selected events"
    elif mode == 'power-stage':
        if catalog or spans:
            raise ValueError('power stage requires one report')
        result = stage.inspect(load_json(raw))
        human = f"Power stage: {result['good']} accepted responses; {result['state']}"
    elif mode == 'batch-timing':
        if catalog or spans:
            raise ValueError('batch timing requires one report')
        result = batch_timing.analyze(load_json(raw))
        human = 'USB Bench host timing: reported SCSI call vs enclosing step'
    elif mode == 'policy-evidence':
        if spans:
            raise ValueError('timestamp spans not supported in this mode')
        obj = load_json(raw)
        if catalog:
            result = evidence.compare(obj, load_json(read_local(catalog, LIMITS[mode])))
            human = 'Selected policy observations across reports'
        else:
            result = evidence.selected(obj)
            human = 'Selected policy observations, with per-width evidence'
    elif mode == 'batch-partial':
        if catalog or spans:
            raise ValueError('partial batch requires one stopped report')
        result = batch_verify.inspect(load_json(raw), partial=True)
        human = f"Stopped USB Bench 0.5.0: {result['successful_prefix_queries']} prefix responses; terminal {result['terminal_operation']}"
    elif mode == 'batch':
        if spans:
            raise ValueError('timestamp spans not supported in this mode')
        obj = load_json(raw)
        if catalog:
            result = batch.compare(obj, load_json(read_local(catalog, LIMITS[mode])))
            human = 'USB Bench 0.5.0 selected policy comparison'
        else:
            result = batch.summarize(obj)
            human = f"USB Bench 0.5.0: {result['good']} GOOD, {result['rejected']} rejected"
    elif mode == 'smart':
        if spans:
            raise ValueError('timestamp spans not supported in this mode')
        obj = load_json(raw)
        if catalog:
            second = load_json(read_local(catalog, LIMITS['standard']))
            if isinstance(second, dict) and second.get('schema') == 'orico.usb.trial.v1':
                result = smart_media.compare(obj, second)
                human = 'SMART/USB Bench selected media comparison'
            elif isinstance(second, dict) and 'json_format_version' in second:
                result = smart_history.compare(obj, second)
                human = 'Saved ATA SMART observation comparison'
            else:
                result = smart.compare(obj, second)
                human = 'SMART/SCSI cross-report comparison'
        else:
            result = smart.selected(obj)
            human = 'Selected SMART report'
    elif mode == 'standard':
        if catalog or spans:
            raise ValueError('standard mode requires one response bundle')
        result = standard.bundle(load_json(raw))
        human = f"Standard storage responses: {len(result['responses'])}; observed disagreements: {len(result['observed_disagreements'])}"
    elif mode == 'incidents':
        if catalog or spans:
            raise ValueError('incident mode requires one event report')
        result = incidents.analyze(load_json(raw))
        human = f"Windows storage events: {result['event_count']}; time groups: {len(result['episodes'])}"
    elif mode == 'power':
        if spans:
            raise ValueError('timestamp spans not supported in this mode')
        obj = load_json(raw)
        if catalog:
            result = power.compare(obj, load_json(read_local(catalog, LIMITS[mode])))
            human = 'Power preflight comparison (reported fields only)'
        else:
            result = power.inspect(obj)
            human = 'Power preflight: ' + result['proposal']['state']
    elif mode in ('bench', 'flash'):
        if spans:
            raise ValueError('timestamp spans not supported in this mode')
        if mode == 'flash':
            if not catalog:
                raise ValueError('second image required')
            result = bench.verify_flash(raw, read_local(catalog, LIMITS[mode]))
            human = 'Flash: ' + result['status']
        else:
            obj = load_json(raw)
            if catalog:
                result = bench.compare(obj, load_json(read_local(catalog, LIMITS[mode])))
                human = 'Selected bench comparison: ' + result['first']['trial'] + ' / ' + result['second']['trial']
            else:
                result = bench.selected(obj)
                human = 'Selected bench report: ' + result['trial'] + ' / ' + result['flash_report']
    elif mode == 'response':
        result = responses.decode(kind, raw)
        fields = result['fields']
        if 'static_label_not_link_speed' in fields and fields['static_label_not_link_speed'] != 'USB3.0':
            fields['static_label_not_link_speed'] = '[redacted]'
        human = 'Response: ' + result['status']
    elif mode == 'uart':
        if not catalog:
            raise ValueError('verified local catalog required')
        result = traces.uart(raw, read_local(catalog, 2<<20),
                            load_json(read_local(spans, 512<<10)) if spans else [])
        human = f"UART candidate matches: {len(result['literal_matches'])}; clock candidates: {len(result['clock_candidates'])}"
    else:
        obj = load_json(raw)
        if not isinstance(obj, dict):
            raise ValueError('JSON object required')
        if mode == 'session':
            result = sessions.report(obj)
            human = sessions.human(result)
        elif mode == 'native':
            result = traces.native(obj)
            human = f"Emulator trace rows: {result['trace_rows']}; stop: {result['stop']}"
        else:
            result = timing.fit(obj['gaps_ns'], obj.get('rates', timing.RATES), obj.get('tolerance', 0.1))
            human = 'Timing fit: ' + result['status']
    return {'schema': 'orico.diag.offline.v1', 'mode': mode,
            'live_transport': 'blocked', 'root_cause': 'not established',
            'privacy': 'Known identifiers redacted; review derived data before sharing.',
            'summary': human, 'analysis': result}


def render(report, fmt='json'):
    data = json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True, allow_nan=False)
    return (report['summary'] + '\n\n' if fmt == 'text' else '') + data + '\n'


def export_report(path, report, fmt='json'):
    data = render(report, fmt)
    with local_path(path).open('x', encoding='utf-8', newline='\n') as f:
        f.write(data)


INPUT_ERRORS = (OSError, ValueError, TypeError, KeyError, AttributeError, IndexError, AssertionError, RecursionError, OverflowError)


def gui():
    import tkinter as tk
    from tkinter import ttk, filedialog, messagebox
    root = tk.Tk()
    root.title('ORICO Diagnostics - Offline')
    root.geometry('920x680')
    root.columnconfigure(0, weight=1)
    root.rowconfigure(2, weight=1)
    frame = ttk.Frame(root, padding=12)
    frame.grid(row=0, column=0, sticky='ew')
    frame.columnconfigure(1, weight=1)
    ttk.Label(frame, text='ORICO Diagnostics | OFFLINE ONLY', font=('TkDefaultFont', 15, 'bold')).grid(row=0, column=0, columnspan=3, sticky='w')
    mode, kind = tk.StringVar(value='session'), tk.StringVar(value='vpd')
    ttk.Label(frame, text='Analysis').grid(row=1, column=0, sticky='w')
    ttk.Combobox(frame, textvariable=mode, values=MODES, state='readonly').grid(row=1, column=1, sticky='ew')
    ttk.Label(frame, text='Response type').grid(row=2, column=0, sticky='w')
    ttk.Combobox(frame, textvariable=kind, values=responses.KINDS, state='readonly').grid(row=2, column=1, sticky='ew')
    paths = [tk.StringVar() for _ in range(3)]
    def pick(var):
        p = filedialog.askopenfilename(parent=root)
        if p:
            var.set(p)
    for i, (label, var) in enumerate(zip(('Input file', 'UART catalog / second bench, batch, policy, power, Flash, SCSI or event file', 'Timestamp spans / Windows events (optional)'), paths), 3):
        ttk.Label(frame, text=label).grid(row=i, column=0, sticky='w', pady=3)
        ttk.Entry(frame, textvariable=var).grid(row=i, column=1, sticky='ew')
        ttk.Button(frame, text='Browse', command=lambda v=var: pick(v)).grid(row=i, column=2)
    actions = ttk.Frame(root, padding=(12,0)); actions.grid(row=1, column=0, sticky='ew')
    output = tk.Text(root, wrap='word', state='disabled'); output.grid(row=2, column=0, sticky='nsew', padx=12, pady=8)
    status = tk.StringVar(value='Device access disabled. Select a saved file.')
    ttk.Label(root, textvariable=status, padding=12).grid(row=3, column=0, sticky='w')
    current = None
    def show(s):
        output.configure(state='normal'); output.delete('1.0', 'end'); output.insert('1.0', s); output.configure(state='disabled')
    def run():
        nonlocal current
        current = None
        show('')
        try:
            current = analyze(mode.get(), paths[0].get(), kind.get(), paths[1].get() or None, paths[2].get() or None)
            show(render(current, 'text')); status.set('Analysis complete. Review before sharing.')
        except INPUT_ERRORS:
            status.set('Analysis failed: invalid, unavailable or unsupported input.')
    def save(fmt):
        if current is None:
            return
        p = filedialog.asksaveasfilename(parent=root, defaultextension='.json' if fmt=='json' else '.txt')
        if p:
            try:
                export_report(p, current, fmt); status.set('Report exported. Existing files are never overwritten.')
            except INPUT_ERRORS:
                messagebox.showerror('Export failed', 'Choose a new local file name.', parent=root)
    ttk.Button(actions, text='Analyze', command=run).pack(side='left')
    ttk.Button(actions, text='Export JSON', command=lambda: save('json')).pack(side='left', padx=5)
    ttk.Button(actions, text='Export text', command=lambda: save('text')).pack(side='left')
    return root


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('mode', nargs='?', choices=MODES)
    p.add_argument('source', nargs='?')
    p.add_argument('--kind', choices=responses.KINDS, default='vpd')
    p.add_argument('--catalog', '--second', dest='catalog'); p.add_argument('--spans', '--events', dest='spans')
    p.add_argument('--output'); p.add_argument('--format', choices=('json','text'), default='json')
    a = p.parse_args()
    if a.mode is None:
        gui().mainloop(); return
    if not a.source:
        p.error('input file required')
    try:
        result = analyze(a.mode, a.source, a.kind, a.catalog, a.spans)
        if a.output:
            export_report(a.output, result, a.format)
        else:
            print(render(result, a.format), end='')
        if a.mode == 'flash' and not result['analysis']['baseline_match']:
            p.exit(1)
    except INPUT_ERRORS:
        p.exit(2, 'Analysis failed: invalid, unavailable or unsupported input/output.\n')


if __name__ == '__main__':
    main()
