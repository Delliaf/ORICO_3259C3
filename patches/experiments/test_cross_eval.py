"""Synthetic guards for the exact cross-window logical manifest."""
import unittest
from pathlib import Path
import cross_eval as c
from cross_views import validate

class Image:
    def __init__(self):
        self.data={(w,b):bytes(range(32)) for w in (1,2) for b in (0,1)}
    def code(self,b,w):return self.data[w,b]

def require(ok,msg):
    if not ok:raise ValueError(msg)

def edit(w="W1",b=0,off=4):
    return {"window":w,"bank":b,"offset":hex(off),"expected":"04","replacement":"ff"}

class CrossWindow(unittest.TestCase):
    def test_exact_views(self):
        old=Image();new=Image()
        for w,b in ((1,0),(2,0),(2,1)):
            a=bytearray(new.code(b,w));a[4]=255;new.data[w,b]=bytes(a)
        validate(old,new,[edit(),edit("W2","both")],require)
        validate(old,new,[edit("W2","both"),edit()],require)
    def test_unlisted_change(self):
        old=Image();new=Image();new.data[1,1]=bytes(32)
        with self.assertRaises(ValueError):validate(old,new,[],require)
    def test_invalid_edits(self):
        for e in (edit("W1",1),edit("W1",False),edit("W2",0),edit("W3",0),
                  edit(off=-1),edit(off=32),{**edit(),"expected":"05"},
                  {**edit(),"replacement":"ffff"}):
            with self.subTest(e=e),self.assertRaises(ValueError):
                validate(Image(),Image(),[e],require)
        with self.assertRaises(ValueError):validate(Image(),Image(),[edit(),edit()],require)
    def test_current_pin(self):
        pins=c.base.legacy.strict_json(c.HERE/"abi15-c09b-pins.json")
        self.assertEqual(pins["commit"],c.CURRENT)
        self.assertEqual(len(pins["files"]),53)
    def test_no_export(self):
        with self.assertRaises(SystemExit) as e:
            c.main(["missing.zip","--deps",".","--caller-source","missing","--output","new.bin"])
        self.assertEqual(e.exception.code,2)
if __name__=="__main__":unittest.main()
