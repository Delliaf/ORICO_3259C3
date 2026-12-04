import copy
import hashlib
import unittest
from unittest.mock import patch
import bench_evidence as b


def fixture(version):
    fields = {'4C6D': '0100001770', '3508': '02', '34F8': 'private',
              'D000': 'private', 'serial': 'private'}
    if version == '0.1.9':
        return {'schema': 'orico.diag.hardware.selected.v1',
                'profile': {'baseline_reference': b.BASELINE},
                'capture': {'scsi_good': 285}, 'selected_xdata_hex': fields}
    if version == '0.2.0':
        return {'schema': 'orico.diag.hardware.extended.v1',
                'baseline_sha256': b.BASELINE, 'scsi_good': 577,
                'w2_ram': {'selected_hex': fields},
                'flash': {'valid_complete_backup': True}}
    return {'schema': 'orico.diag.hardware.mmio.v1', 'scsi_good': 589,
            'selected_hex': fields, 'mmio': {'values_hex': {'7058': '54'}},
            'source_hashes': {'flash_pass1': b.BASELINE, 'flash_pass2': b.BASELINE},
            'flash': {'bytes': 524288, 'passes': 2, 'verified_chunks': 32,
                      'passes_equal': True, 'baseline_hash_match': True}}


class BenchTests(unittest.TestCase):
    def test_import(self):
        for version in ('0.1.9', '0.2.0', '0.2.1'):
            with self.subTest(version=version):
                r = b.selected(fixture(version))
                self.assertEqual(r['trial'], version)
                self.assertNotIn('private', str(r))
                self.assertFalse(r['live_authorized'])
                self.assertFalse(r['running_code_attested'])
                self.assertEqual(r['fields']['W2_XDATA:4C6D'], '0100001770')
        self.assertEqual(b.selected(fixture('0.2.0'))['flash_report'], 'known_invalid_trial')
        self.assertEqual(b.selected(fixture('0.2.1'))['flash_report'], 'reported_baseline_match')

    def test_compare_missing_and_address_spaces(self):
        a, c = fixture('0.1.9'), fixture('0.2.1')
        c['selected_hex']['3508'] = '03'
        c['selected_hex']['7058'] = 'FF'
        del c['selected_hex']['4C6D']
        rows = {r['field']: r for r in b.compare(a, c)['differences']}
        self.assertEqual(rows['W2_XDATA:3508']['state'], 'different')
        self.assertEqual(rows['W2_XDATA:4C6D']['state'], 'missing')
        self.assertIsNone(rows['W2_XDATA:4C6D']['after'])
        self.assertEqual(rows['MMIO:7058']['before'], None)
        self.assertNotIn('W2_XDATA:7058', rows)
        self.assertEqual(b.compare(a, a)['differences'][0]['state'], 'equal')

    def test_invalid_values(self):
        for value in ('0', 'GG', '0000', ' 0', 0, None):
            with self.subTest(value=value):
                a = fixture('0.1.9')
                a['selected_xdata_hex']['3508'] = value
                with self.assertRaises(ValueError):
                    b.selected(a)
        for count in (True, -1, 1000001, '285'):
            a = fixture('0.1.9')
            a['capture']['scsi_good'] = count
            with self.assertRaises(ValueError):
                b.selected(a)
        a = fixture('0.1.9')
        a['profile']['baseline_reference'] = 'wrong'
        with self.assertRaises(ValueError):
            b.selected(a)
        for bad in (None, [], {}, {'schema': []}):
            with self.assertRaises(ValueError):
                b.selected(bad)

    def test_report_hash_is_not_byte_verification(self):
        a = fixture('0.2.1')
        a['source_hashes']['flash_pass2'] = 'wrong'
        self.assertEqual(b.selected(a)['flash_report'], 'not_established')
        a = fixture('0.2.1')
        a['flash']['verified_chunks'] = 31
        self.assertEqual(b.selected(a)['flash_report'], 'not_established')

    def test_actual_backup(self):
        a = bytes(b.FLASH_SIZE)
        c = b'\x01' + a[1:]
        r = b.verify_flash(a, a)
        self.assertTrue(r['images_equal'])
        self.assertFalse(r['baseline_match'])
        self.assertFalse(b.verify_flash(a, c)['images_equal'])
        self.assertFalse(r['independent_acquisition_established'])
        self.assertFalse(r['restore_qualified'])
        with patch.object(b, 'BASELINE', hashlib.sha256(a).hexdigest()):
            self.assertTrue(b.verify_flash(a, a)['baseline_match'])
            self.assertFalse(b.verify_flash(a, c)['baseline_match'])
        for bad in (a[:-1], a + b'\0', bytearray(a), None):
            with self.assertRaises(ValueError):
                b.verify_flash(a, bad)


if __name__ == '__main__':
    unittest.main()
