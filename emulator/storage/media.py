"""Deterministic virtual sector medium; never opens or writes a device.

Durability refers to the model's committed overlay, not host file persistence.
The optional base is an immutable byte image. All mutations are copy-on-write.
"""
from dataclasses import dataclass
import hashlib
import json

SECTOR = 512
MAX_TRANSFER = 65536
OPS = ('read', 'write', 'flush', 'trim')
ZERO = bytes(SECTOR)

class MediaError(RuntimeError):
    def __init__(self, code, operation):
        self.code, self.operation = code, operation
        super().__init__(f'{operation}: {code}')

@dataclass(frozen=True)
class MediaState:
    identity: str
    durable: tuple
    dirty: tuple
    online: bool
    cache: bool
    faults: tuple

class Media:
    """Sparse fixed-capacity 512-byte logical sectors, independent per instance.

    Zero-fill unallocated sectors; deterministic zero after TRIM is a model
    policy (not a universal ATA guarantee). FUA persists only written LBAs.
    Faults occur before mutation and are explicit, not torn-write models.
    """
    def __init__(self, sectors, *, name, kind='hdd', base=b'', cache=True, trim=False):
        if type(sectors) is not int or not 1 <= sectors <= (1 << 48):
            raise ValueError('invalid sector capacity')
        if not isinstance(name, str) or not name or kind not in ('hdd', 'ssd', 'smr'):
            raise ValueError('explicit medium identity and kind required')
        if type(base) is not bytes or len(base)%SECTOR or len(base)//SECTOR > sectors:
            raise ValueError('base must be immutable sector-aligned image within capacity')
        if type(cache) is not bool or type(trim) is not bool:
            raise ValueError('invalid cache/TRIM policy')
        self.sectors, self.name, self.kind, self.base, self.trim_supported = sectors,name,kind,base,trim
        self.identity=hashlib.sha256(json.dumps([name,kind,sectors,trim,hashlib.sha256(base).hexdigest()],separators=(',',':')).encode()).hexdigest()
        self._durable={}
        self._dirty={}
        self.online=True
        self.cache=cache
        self._faults=[]

    def _range(self, lba, count, operation):
        if type(lba) is not int or type(count) is not int or not 0 <= lba < self.sectors or not 1 <= count <= MAX_TRANSFER or count > self.sectors-lba:
            raise MediaError('bounds',operation)
        return range(lba,lba+count)

    def fail_next(self, operation, code='io-error'):
        if operation not in OPS or not isinstance(code,str) or not code:
            raise ValueError('invalid fault')
        self._faults.append((operation,code))

    def _check(self, operation):
        if not self.online:
            raise MediaError('offline',operation)
        for i,(op,code) in enumerate(self._faults):
            if op==operation:
                self._faults.pop(i)
                raise MediaError(code,operation)

    def _base(self, lba):
        return self.base[lba*SECTOR:(lba+1)*SECTOR] if lba < len(self.base)//SECTOR else ZERO

    def _sector(self, lba):
        if lba in self._dirty:
            return self._dirty[lba]
        return self._durable.get(lba,self._base(lba))

    def read(self, lba, count=1):
        addresses=self._range(lba,count,'read')
        self._check('read')
        return b''.join(self._sector(a) for a in addresses)

    def write(self, lba, data, *, fua=False):
        if type(data) is not bytes or len(data)%SECTOR or type(fua) is not bool:
            raise MediaError('invalid-data','write')
        addresses=self._range(lba,len(data)//SECTOR,'write')
        self._check('write')
        updates={a:data[i*SECTOR:(i+1)*SECTOR] for i,a in enumerate(addresses)}
        if self.cache and not fua:
            self._dirty.update(updates)
        else:
            self._durable.update(updates)
            for a in updates:
                self._dirty.pop(a,None)

    def flush(self):
        self._check('flush')
        self._durable.update(self._dirty)
        self._dirty.clear()

    def set_cache(self, enabled):
        if type(enabled) is not bool:
            raise ValueError('cache policy must be bool')
        if not self.online:
            raise MediaError('offline','set-cache')
        if self.cache and not enabled:
            self.flush()  # a failed flush must leave cache enabled
        self.cache=enabled

    def trim(self, lba, count):
        self.trim_ranges(((lba,count),))

    def trim_ranges(self, ranges):
        # Validate all descriptors before any mutation or fault consumption.
        if not isinstance(ranges,(tuple,list)) or len(ranges)>64:
            raise MediaError('invalid-data','trim')
        addresses=[]
        total=0
        for item in ranges:
            if not isinstance(item,(tuple,list)) or len(item)!=2:
                raise MediaError('invalid-data','trim')
            r=self._range(*item,'trim')
            total+=len(r)
            if total>MAX_TRANSFER:
                raise MediaError('bounds','trim')
            addresses.append(r)
        if not self.trim_supported:
            raise MediaError('unsupported','trim')
        self._check('trim')
        for r in addresses:
            for a in r:
                self._durable[a]=ZERO
                self._dirty.pop(a,None)

    def power_loss(self):
        self._dirty.clear()
        self.online=False

    def power_on(self):
        self.online=True

    def snapshot(self):
        return MediaState(self.identity,tuple(sorted(self._durable.items())),tuple(sorted(self._dirty.items())),self.online,self.cache,tuple(self._faults))

    def validate(self, state):
        if not isinstance(state,MediaState) or state.identity!=self.identity or type(state.online) is not bool or type(state.cache) is not bool:
            raise ValueError('medium snapshot identity mismatch')
        if state.dirty and (not state.online or not state.cache):
            raise ValueError('impossible dirty cache')
        for entries in (state.durable,state.dirty):
            if type(entries) is not tuple:
                raise ValueError('immutable overlay required')
            seen=set()
            for a,v in entries:
                if type(a) is not int or not 0 <= a < self.sectors or a in seen or type(v) is not bytes or len(v)!=SECTOR:
                    raise ValueError('invalid sector overlay')
                seen.add(a)
        if type(state.faults) is not tuple or any(op not in OPS or not isinstance(code,str) or not code for op,code in state.faults):
            raise ValueError('invalid fault queue')

    def restore(self, state):
        self.validate(state)
        self._durable=dict(state.durable)
        self._dirty=dict(state.dirty)
        self.online,self.cache=state.online,state.cache
        self._faults=list(state.faults)
