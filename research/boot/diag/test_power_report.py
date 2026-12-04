import copy
import json
import tempfile
import unittest
from pathlib import Path
import orico_diagnostics as workbench
import power_report as report
from trial040 import power_preflight as power
from trial031 import logical_address as logical
from bench_evidence import BASELINE


def fixture(enabled=1, timer=6000, saved=1, lun=0):
    address = dict(port=2, path=0, target=0, lun=lun)
    pages = {}
    steps = []
    for i, n in enumerate(report.HOST):
        steps.append(dict(name=n, status='ok', host_start_ns=2*i, host_end_ns=2*i+1))
    for i, name in enumerate(report.OPS, 4):
        if name == 'inquiry':
            response = dict(vendor='External', product='USB3.0\x00', revision='0007')
            cdb, size = '120000002400', 36
        else:
            pc = power.PAGES[name]
            payload = bytearray(48)
            payload[:2] = b'\x00\x2e'
            payload[8:10] = b'\x9a\x26'
            payload[11] = (enabled, 1, 1, saved)[pc]
            payload[16:20] = (timer, 0xffffffff, 18000, 6000)[pc].to_bytes(4, 'big')
            response = power.decode(name, bytes(payload))
            pages[name] = copy.deepcopy(response)
            cdb, size = power.command(name)
            cdb = cdb.hex()
        q = dict(operation=name, scsi_status=0, scsi_address=dict(address),
                 requested=size, captured_length=size, driver_transfer_length=size,
                 cdb_hex=cdb, response=response)
        steps.append(dict(name='step', status='scsi_good', host_start_ns=2*i,
                          host_end_ns=2*i+1, result=q))
    return dict(schema='orico.usb.trial.v1', version='0.4.0', trial_mode='standard_power_page_preflight',
                profile_baseline_sha256=BASELINE, state='complete',
                owner_confirmed_expendable_single_disk=True, bay_owner_label=None,
                logical_device=logical.summary(address), steps=steps,
                power_preflight=dict(schema='orico.diag.power_preflight.v1', complete=True,
                    write_performed=False, physical_effects_proven=False,
                    pages=pages, proposal=power.proposal(pages)))


class PowerReport(unittest.TestCase):
    def test_import(self):
        r = fixture()
        r['private'] = 'PRIVATE_MARKER'
        r['steps'][5]['result']['response']['private'] = 'PRIVATE_MARKER'
        out = report.inspect(r)
        self.assertEqual(out['proposal']['state'], 'candidate_for_separate_review')
        self.assertEqual(out['pages']['current']['timer_raw_be32'], 6000)
        self.assertFalse(out['digests_recomputed_from_raw_pages'])
        self.assertFalse(out['live_authorized'])
        self.assertNotIn('PRIVATE_MARKER', json.dumps(out))
        self.assertNotIn('cdb_hex', json.dumps(out))

    def test_report_mutations(self):
        cases = [
            (('state',), 'stopped'),
            (('version',), '0.3.1'),
            (('owner_confirmed_expendable_single_disk',), 1),
            (('bay_owner_label',), 'B'),
            (('steps', 0, 'status'), 'error'),
            (('steps', 5, 'host_start_ns'), 0),
            (('steps', 5, 'result', 'scsi_status'), False),
            (('steps', 5, 'result', 'requested'), 47),
            (('steps', 5, 'result', 'cdb_hex'), '00'),
            (('steps', 5, 'result', 'scsi_address', 'lun'), 1),
            (('steps', 4, 'result', 'response', 'revision'), '0008'),
            (('steps', 5, 'result', 'response', 'page_control'), False),
            (('steps', 5, 'result', 'response', 'standby_z_bit'), True),
            (('steps', 5, 'result', 'response', 'timer_raw_be32'), -1),
            (('steps', 5, 'result', 'response', 'page_sha256'), 'bad'),
            (('logical_device', 'physical_bay'), 'A'),
            (('power_preflight', 'write_performed'), True),
            (('power_preflight', 'pages', power.ORDER[0], 'timer_raw_be32'), 1),
            (('power_preflight', 'proposal', 'requested_timer_raw'), 0),
            (('power_preflight', 'proposal', 'write_performed'), 0),
        ]
        for path, value in cases:
            with self.subTest(path=path):
                r = fixture()
                obj = r
                for key in path[:-1]: obj = obj[key]
                obj[path[-1]] = value
                with self.assertRaises(ValueError): report.inspect(r)

    def test_comparison(self):
        a = fixture()
        b = fixture(enabled=0)
        r = report.compare(a, b)
        self.assertTrue(r['reported_current_only_disable_pattern'])
        self.assertFalse(r['same_device_established'])
        self.assertFalse(r['persistence_proven'])
        for bad in (a, fixture(enabled=0,timer=1), fixture(enabled=0,saved=0), fixture(enabled=0,lun=1)):
            self.assertFalse(report.compare(a,bad)['reported_current_only_disable_pattern'])
        # Changed other field with same visible timer: reported hash must block pattern.
        b = fixture(enabled=0)
        for obj in (b['steps'][5]['result']['response'], b['power_preflight']['pages'][power.ORDER[0]]):
            obj['other_page_fields_sha256'] = 'f'*64
        b['power_preflight']['proposal'] = power.proposal(b['power_preflight']['pages'])
        self.assertFalse(report.compare(a,b)['reported_current_only_disable_pattern'])

    def test_workbench(self):
        with tempfile.TemporaryDirectory() as td:
            a = Path(td)/'a.json'; b = Path(td)/'b.json'
            a.write_text(json.dumps(fixture())); b.write_text(json.dumps(fixture(enabled=0)))
            self.assertEqual(workbench.analyze('power', a)['analysis']['scsi_good_reported'],5)
            self.assertTrue(workbench.analyze('power', a, catalog=b)['analysis']['reported_current_only_disable_pattern'])
            self.assertIn('power', workbench.MODES)
            with self.assertRaises(ValueError): workbench.analyze('power', a, spans=b)
            out = Path(td)/'export.json'
            workbench.export_report(out, workbench.analyze('power',a))
            self.assertEqual(json.loads(out.read_text())['live_transport'],'blocked')
            with self.assertRaises(FileExistsError): workbench.export_report(out, workbench.analyze('power',a))

if __name__ == '__main__': unittest.main()
