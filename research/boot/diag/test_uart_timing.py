#!/usr/bin/env python3
import unittest
from uart_timing import fit,RATES
class Timing(unittest.TestCase):
    def test_synthetic_rates(self):
        for r in RATES:
            gaps=[round(1e9/r*k) for k in (1,2,3,7,9)]
            v=fit(gaps);self.assertIn(r,[x['candidate_baud'] for x in v['candidates']]);self.assertFalse(v['physical_baud_confirmed'])
    def test_ambiguity(self):
        v=fit([8681,17361,26042],rates=[115200,230400,460800]);self.assertEqual(v['status'],'ambiguous_candidates');self.assertEqual([x['candidate_baud'] for x in v['candidates']],[115200,230400])
    def test_jitter(self):
        self.assertEqual(fit([8681+100,17361-100,78125+100],rates=[115200,230400])['status'],'one_compatible_candidate')
        self.assertEqual(fit([1000,1234],rates=[115200])['status'],'no_compatible_candidate')
    def test_bad_input(self):
        for x in ([],[0],[True],[-1],[1.5]):
            with self.assertRaises(ValueError):fit(x)
        for rates in ([],[0],[True]):
            with self.assertRaises(ValueError):fit([1000],rates=rates)
if __name__=='__main__':unittest.main()
