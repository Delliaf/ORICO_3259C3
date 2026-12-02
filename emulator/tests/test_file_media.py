"""Persistent virtual overlay tests, including abrupt child process exit."""
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from emulator.storage.file_media import FileMedia,FILENAME
from emulator.storage.media import MediaError,SECTOR,ZERO

def block(x):return bytes([x])*SECTOR

class FileMediaTests(unittest.TestCase):
    def assert_error(self,code,fn,*args,**kwargs):
        with self.assertRaises(MediaError) as cm:fn(*args,**kwargs)
        self.assertEqual(cm.exception.code,code)
    def test_persistence_and_immutable_base(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/'disk'
            kwargs=dict(name='port0',base=block(1)*4,trim=True)
            with FileMedia(root,4,create=True,**kwargs) as disk:
                disk.write(0,block(2)*2)
                disk.write(1,block(3),fua=True)
                disk.trim(2,1)
                self.assertEqual(disk.read(0,4),block(2)+block(3)+ZERO+block(1))
            with FileMedia(root,4,**kwargs) as disk:
                self.assertEqual(disk.read(0,4),block(1)+block(3)+ZERO+block(1))
                disk.write(3,block(4));disk.flush()
                self.assertEqual(disk.base,block(1)*4)
            with FileMedia(root,4,**kwargs) as disk:
                self.assertEqual(disk.read(3),block(4))
            with self.assertRaises(ValueError):FileMedia(root,4,name='wrong')
            with self.assertRaises(FileExistsError):FileMedia(root,4,create=True,**kwargs)
    def test_abrupt_exit(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/'disk'
            code="""import os,sys
from emulator.storage.file_media import FileMedia
m=FileMedia(sys.argv[1],4,name='port',create=True)
m.write(0,b'a'*512)
m.write(1,b'b'*512,fua=True)
m.write(2,b'c'*512);m.flush()
m.write(3,b'd'*512)
os._exit(0)
"""
            subprocess.run([sys.executable,'-c',code,str(root)],check=True,timeout=20)
            with FileMedia(root,4,name='port') as disk:
                self.assertEqual(disk.read(0,4),b'a'*512+b'b'*512+b'c'*512+ZERO)
    def test_stale_writer_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/'disk'
            with FileMedia(root,4,name='disk',create=True) as a,FileMedia(root,4,name='disk') as b:
                a.write(0,block(1),fua=True)
                self.assert_error('persistent-io-error',b.write,1,block(2),fua=True)
                self.assert_error('offline',b.power_on)
            with FileMedia(root,4,name='disk') as c:
                self.assertEqual(c.read(0,2),block(1)+ZERO)
    def test_failed_flush_quarantines(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/'disk'
            with FileMedia(root,4,name='disk',create=True) as disk:
                disk.write(0,block(1),fua=True)
                disk.write(1,block(2))
                lock=sqlite3.connect(root/FILENAME,isolation_level=None)
                try:
                    lock.execute('BEGIN IMMEDIATE')
                    self.assert_error('persistent-io-error',disk.flush)
                    self.assert_error('offline',disk.read,0)
                finally:lock.close()
            with FileMedia(root,4,name='disk') as disk:
                self.assertEqual(disk.read(0,2),block(1)+ZERO)
    def test_snapshot_restore_and_large_lba(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/'disk';n=1<<48
            with FileMedia(root,n,name='disk',create=True) as disk:
                disk.write(n-1,block(5),fua=True);s=disk.snapshot()
                disk.write(n-1,block(6),fua=True);disk.write(0,block(7),fua=True)
                disk.restore(s)
            with FileMedia(root,n,name='disk') as disk:
                self.assertEqual(disk.read(n-1),block(5))
                self.assertEqual(disk.read(0),ZERO)
    def test_foreign_file_rejected_without_change(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/FILENAME
            path.write_bytes(b'foreign file')
            with self.assertRaises(ValueError):FileMedia(d,4,name='disk')
            self.assertEqual(path.read_bytes(),b'foreign file')
