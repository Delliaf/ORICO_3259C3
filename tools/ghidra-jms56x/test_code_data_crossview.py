import unittest
import code_data_crossview as m

class CrossView(unittest.TestCase):
    def test_literal_and_wrap(self):
        code=bytes.fromhex('7e127f34120010')
        graph={0:(2,'MOV R6,#12',None),2:(2,'MOV R7,#34',None),4:(3,'LCALL 0010',16)}
        self.assertEqual(m.literal_prefix(code,graph,4),0x1234)
        self.assertIsNone(m.literal_prefix(code,{4:graph[4]},4))
        self.assertEqual(m.raw_direct(code,16),{4})
    def test_null_range(self):
        self.assertEqual(m.string_span(b'ab\0c',0),(0,3))
        self.assertIsNone(m.string_span(b'ab\0c',3))
        self.assertIsNone(m.string_span(b'\0',65536))
    def test_manifest(self):
        views={'W1b0':b'\x11\x22','W1b1':b'\x33\x44','W2both':b'\x11\x22'}
        domains={'W1b0':{7:{'ranges':[[0,2]]}},'W1b1':{},'W2both':{}}
        manifest={'schema':2,'baseline_sha256':m.BASELINE,'edits':[{'window':'W1','bank':0,'offset':'0x0','expected':'1122','replacement':'1133'}]}
        row=m.audit_manifest(manifest,views,domains)['views']['W1b0']
        self.assertEqual((row['reserved_bytes'],row['changed_bytes']),(2,1))
        self.assertEqual(row['conditional_intersections']['0007'],{'reserved':[[0,2]],'changed':[[1,2]]})
        self.assertFalse(row['global_reachability_proven'])
        manifest['edits'][0]['bank']='both'
        with self.assertRaises(ValueError): m.audit_manifest(manifest,views,domains)
        manifest['edits'][0]['bank']=0; manifest['edits']*=2
        with self.assertRaises(ValueError): m.audit_manifest(manifest,views,domains)
    def test_bitmask_intervals(self):
        self.assertEqual(m.spans({0,1,3,65535}),[[0,2],[3,4],[65535,65536]])

if __name__=='__main__': unittest.main()
