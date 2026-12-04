"""Synthetic images only; no original firmware required or emitted."""
import contextlib
import io
from pathlib import Path
import tempfile
import unittest
import zipfile
from emulator.memory import spi
from emulator.memory.codec import transform, inner_checksum, verify_inner

# Independent slow MSB-first CRC oracle; does not use zlib or production CRC.
def reference_crc(data, initial=0xffffffff):
    state = initial
    for i in range(0, len(data), 4):
        for b in data[i:i+4][::-1]:
            for k in range(8):
                carry = ((state >> 31) ^ (b >> k)) & 1
                state = ((state << 1) & 0xffffffff) ^ (0x04c11db7 if carry else 0)
    return state

def seal(buf, base):
    # Header contains mirror, so seal it last. Footer excludes header.
    for start, end, name in spi.FIELDS[1:]:
        v = reference_crc(buf[base+start:base+end], 0 if name == 'footer' else 0xffffffff)
        if name == 'footer':
            v ^= spi.FOOTER_XOR
        buf[base+end:base+end+4] = v.to_bytes(4, 'big')
    buf[base+0x208:base+0x20c] = buf[base+0x1fffc:base+0x20000]
    reseal_header(buf, base)

def reseal_header(buf, base):
    buf[base+0x3fc:base+0x400] = reference_crc(buf[base:base+0x3fc]).to_bytes(4, 'big')

def synthetic():
    buf = bytearray(spi.SIZE)
    for idx, base in enumerate(spi.BASES):
        payload = bytes([0x74, idx, 0x80, 0xfe]) * ((spi.W1_LENGTHS[idx]-4)//4)
        encoded = transform(payload + inner_checksum(payload).to_bytes(4, 'little'))
        buf[base+0x1000:base+0x1000+len(encoded)] = encoded
        buf[base+0x10000:base+0x10004] = bytes([0x74, idx+2, 0x80, 0xfe])
        buf[base+0x1fff0:base+0x1fff8] = b'EXROMEND'
        seal(buf, base)
    return bytes(buf)

class SpiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = synthetic()
        cls.digest = spi.sha(cls.raw)

    def accept(self, raw):
        return spi.parse(raw, spi.sha(raw))

    def test_both_banks_and_independent_crc(self):
        image = self.accept(self.raw)
        self.assertEqual(len(image.banks), 2)
        for idx in (0, 1):
            self.assertEqual(image.code(idx, 1)[:4], bytes([0x74, idx, 0x80, 0xfe]))
            self.assertEqual(image.code(idx, 2)[:4], bytes([0x74, idx+2, 0x80, 0xfe]))
            self.assertEqual(len(image.code(idx, 1)), spi.W1_LENGTHS[idx]-4)
            self.assertEqual(len(image.code(idx, 2)), 0xfff0)
            self.assertEqual(len(image.banks[idx].crc_fields), 5)
        self.assertNotEqual(image.code(0, 2), image.code(1, 2))
        self.assertFalse(image.report()['physical_mapping_verified'])
        self.assertEqual(spi.sha(self.raw), self.digest)

    def test_codec_roundtrip_and_corruption(self):
        payload = bytes(range(256))
        decoded = payload + inner_checksum(payload).to_bytes(4, 'little')
        self.assertEqual(transform(transform(decoded)), decoded)
        self.assertTrue(verify_inner(decoded))
        self.assertFalse(verify_inner(bytes([1])+decoded[1:]))

    def test_crc_oracle(self):
        for length in (0, 4, 8, 256):
            data = bytes(range(256))[:length]
            for seed in (0, 0xffffffff, 0x12345678):
                self.assertEqual(spi.crc(data, seed), reference_crc(data, seed))
        with self.assertRaises(spi.ImageError):
            spi.crc(b'x')

    def test_hash_size_and_type(self):
        for raw, digest in ((self.raw, spi.BASELINE), (self.raw[:-1], self.digest),
                            (self.raw, 'wrong'), (bytearray(self.raw), self.digest)):
            with self.subTest(digest=digest), self.assertRaises(spi.ImageError):
                spi.parse(raw, digest)

    def test_outer_corruption_all_fields(self):
        for base in spi.BASES:
            for _, end, name in spi.FIELDS:
                buf = bytearray(self.raw)
                buf[base+end] ^= 1
                with self.subTest(base=base, name=name), self.assertRaises(spi.ImageError):
                    self.accept(bytes(buf))

    def test_inner_corruption_even_with_valid_outer_crc(self):
        buf = bytearray(self.raw)
        buf[0x21000] ^= 1
        seal(buf, spi.BASES[1])
        with self.assertRaisesRegex(spi.ImageError, 'inner checksum'):
            self.accept(bytes(buf))

    def test_mirror_even_with_valid_header_crc(self):
        buf = bytearray(self.raw)
        buf[0x208] ^= 1
        reseal_header(buf, 0)
        with self.assertRaisesRegex(spi.ImageError, 'footer mirror'):
            self.accept(bytes(buf))

    def test_bad_mapping(self):
        image = self.accept(self.raw)
        for bank, window in ((2, 1), (-1, 2), (True, 1), (0, 3), (0, True)):
            with self.assertRaises(spi.ImageError):
                image.code(bank, window)

    def test_raw_cli_and_zip(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'synthetic.bin'
            path.write_bytes(self.raw)
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(spi.main([str(path), '--expected-sha256', self.digest]), 0)
            self.assertIn(self.digest, output.getvalue())
            self.assertEqual(path.read_bytes(), self.raw)
            zpath = path.with_suffix('.zip')
            def write_zip(second):
                with zipfile.ZipFile(zpath, 'w') as z:
                    z.writestr('orico_spi_1.bin', self.raw)
                    z.writestr('orico_spi_2.bin', second)
                    z.writestr('orico_header.bin', self.raw[:512])
            write_zip(self.raw)
            self.assertEqual(spi.read_source(zpath), self.raw)
            write_zip(bytes([1])+self.raw[1:])
            with self.assertRaisesRegex(spi.ImageError, 'dumps differ'):
                spi.read_source(zpath)
            with self.assertRaises(spi.ImageError):
                spi.read_source(directory)
            path.write_bytes(self.raw + b'x')
            with self.assertRaises(spi.ImageError):
                spi.read_source(path)

if __name__ == '__main__':
    unittest.main()
