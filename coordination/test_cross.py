"""Cross-workstream CRC/codec checks on synthetic data only."""
import random
import unittest
from patches import builder
from emulator.memory import spi, codec
from emulator.tests.test_spi import synthetic, seal

class CrossTests(unittest.TestCase):
    def test_crc_three_paths(self):
        r=random.Random(565)
        for length in (0,4,8,64,256,1024):
            data=bytes(r.randrange(256) for _ in range(length))
            for seed in (0,1,0xffffffff,0x52325032):
                self.assertEqual(builder.crc(data,seed),builder.crc_independent(data,seed))
                self.assertEqual(builder.crc(data,seed),spi.crc(data,seed))
    def test_identical_w2_and_outer_crc(self):
        # The builder deliberately refuses distinct W2 copies; the emulator accepts both.
        raw=bytearray(synthetic())
        raw[0x30000:0x3fffc]=raw[0x10000:0x1fffc]
        seal(raw,0x20000)
        data=bytes(raw)
        self.assertEqual(len(builder.verify(data)),10)
        image=spi.parse(data,spi.sha(data))
        self.assertEqual(image.code(0,2),image.code(1,2))
        self.assertEqual(image.code(0,1)[:4],bytes([0x74,0,0x80,0xfe]))
        self.assertEqual(image.code(1,1)[:4],bytes([0x74,1,0x80,0xfe]))
    def test_inner_boundary_distinct_from_outer(self):
        raw=bytearray(synthetic())
        raw[0x30000:0x3fffc]=raw[0x10000:0x1fffc]
        raw[0x21000]^=1
        seal(raw,0x20000)
        data=bytes(raw)
        self.assertEqual(len(builder.verify(data)),10) # outer-only verifier, known boundary
        with self.assertRaisesRegex(spi.ImageError,"inner checksum"):
            spi.parse(data,spi.sha(data))
    def test_codec_roundtrip(self):
        data=bytes(range(256))
        self.assertEqual(codec.transform(codec.transform(data)),data)
if __name__=="__main__":
    unittest.main()
