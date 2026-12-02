"""Persistent virtual-media overlay using a dedicated SQLite file.

Only an explicitly created directory or an existing matching emulator store
is accepted. Never opens a device or modifies the immutable base image.
Model durability is acknowledged only after a synchronous transaction.
"""
from pathlib import Path
import sqlite3
import stat
from .media import Media, MediaError, SECTOR

APP_ID=0x4f524943  # "ORIC"
VERSION=1
FILENAME='overlay.sqlite3'

class FileMedia(Media):
    """Single active session per store; generation check rejects stale commits.

    Cache policy and faults are volatile across process reopen. Base image
    bytes and identity must be supplied again, exactly as at creation.
    """
    def __init__(self, directory, sectors, *, create=False, **kwargs):
        super().__init__(sectors,**kwargs)
        if type(create) is not bool:
            raise ValueError('create must be bool')
        root=Path(directory)
        self._conn=None
        self._poisoned=False
        if create:
            # Exclusive new namespace; never repurpose an existing directory.
            root.mkdir(mode=0o700)
        if root.is_symlink() or not root.is_dir():
            raise ValueError('expected dedicated non-symlink store directory')
        path=root/FILENAME
        if not create and (path.is_symlink() or not path.is_file() or not stat.S_ISREG(path.lstat().st_mode)):
            raise ValueError('missing or non-regular overlay')
        if not create:
            # Reject unrelated files before SQLite can perform journal recovery.
            with path.open('rb') as f:
                header=f.read(100)
            if (len(header)!=100 or header[:16]!=b'SQLite format 3\0' or
                int.from_bytes(header[68:72],'big')!=APP_ID or
                int.from_bytes(header[60:64],'big')!=VERSION):
                raise ValueError('not an emulator overlay header')
        self.path=path
        mode='rwc' if create else 'rw'
        try:
            self._conn=sqlite3.connect(path.resolve().as_uri()+'?mode='+mode,uri=True,
                                      isolation_level=None,timeout=0)
            db=self._conn
            if create:
                db.execute('PRAGMA journal_mode=DELETE')
                db.execute('PRAGMA synchronous=FULL')
                db.execute('BEGIN IMMEDIATE')
                db.execute(f'PRAGMA application_id={APP_ID}')
                db.execute(f'PRAGMA user_version={VERSION}')
                db.execute('CREATE TABLE meta (id INTEGER PRIMARY KEY CHECK(id=1), identity TEXT NOT NULL, generation INTEGER NOT NULL CHECK(generation>=0))')
                db.execute('CREATE TABLE sectors (lba INTEGER PRIMARY KEY CHECK(lba>=0), data BLOB NOT NULL CHECK(length(data)=512))')
                db.execute('INSERT INTO meta VALUES (1,?,0)',(self.identity,))
                db.execute('COMMIT')
            if db.execute('PRAGMA application_id').fetchone()!=(APP_ID,) or db.execute('PRAGMA user_version').fetchone()!=(VERSION,):
                raise ValueError('not an emulator overlay')
            if db.execute('PRAGMA journal_mode').fetchone()!=('delete',):
                raise ValueError('unsupported journal mode')
            db.execute('PRAGMA synchronous=FULL')
            db.execute('BEGIN')
            meta=db.execute('SELECT id,identity,generation FROM meta').fetchall()
            if len(meta)!=1 or meta[0][:2]!=(1,self.identity) or type(meta[0][2]) is not int or meta[0][2]<0:
                raise ValueError('overlay identity mismatch')
            if db.execute('PRAGMA quick_check').fetchall()!=[('ok',)]:
                raise ValueError('overlay integrity failure')
            rows=db.execute('SELECT lba,data FROM sectors ORDER BY lba').fetchall()
            if any(type(a) is not int or not 0<=a<self.sectors or type(v) is not bytes or len(v)!=SECTOR for a,v in rows):
                raise ValueError('invalid overlay sector')
            self._durable=dict(rows)
            self._generation=meta[0][2]
            db.execute('COMMIT')
        except Exception:
            if self._conn is not None:
                self._conn.close()
                self._conn=None
            raise

    def _persist(self,before,operation):
        # Before any acknowledgment of durable completion, check generation
        # and commit the exact change set atomically. No silent retry.
        db=self._conn
        if db is None or self._poisoned:
            raise MediaError('offline',operation)
        previous=dict(before.durable)
        try:
            db.execute('BEGIN IMMEDIATE')
            if db.execute('SELECT generation FROM meta WHERE id=1').fetchone()!=(self._generation,):
                raise sqlite3.DatabaseError('stale overlay generation')
            changed=[(a,v) for a,v in self._durable.items() if previous.get(a)!=v]
            removed=[(a,) for a in previous if a not in self._durable]
            db.executemany('INSERT OR REPLACE INTO sectors VALUES (?,?)',changed)
            db.executemany('DELETE FROM sectors WHERE lba=?',removed)
            db.execute('UPDATE meta SET generation=generation+1 WHERE id=1')
            db.execute('COMMIT')
            self._generation+=1
        except sqlite3.Error as exc:
            if db.in_transaction:
                try:db.execute('ROLLBACK')
                except sqlite3.Error:pass
            # A failed COMMIT can be ambiguous. Never acknowledge; quarantine
            # this session and require reopen/validation of the database.
            super().restore(before)
            self._dirty.clear()
            self.online=False
            self._poisoned=True
            raise MediaError('persistent-io-error',operation) from exc

    def write(self,lba,data,*,fua=False):
        before=self.snapshot()
        super().write(lba,data,fua=fua)
        if fua or not self.cache:
            self._persist(before,'write')

    def flush(self):
        before=self.snapshot()
        super().flush()
        self._persist(before,'flush')

    def trim_ranges(self,ranges):
        before=self.snapshot()
        super().trim_ranges(ranges)
        self._persist(before,'trim')

    def restore(self,state):
        if self._conn is None or self._poisoned:
            raise MediaError('offline','restore')
        before=self.snapshot()
        super().restore(state)
        self._persist(before,'restore')

    def power_on(self):
        if self._conn is None or self._poisoned:
            raise MediaError('offline','power-on')
        super().power_on()

    def close(self):
        self.power_loss()
        if self._conn is not None:
            self._conn.close()
            self._conn=None

    def __enter__(self):
        return self

    def __exit__(self,*exc):
        self.close()
