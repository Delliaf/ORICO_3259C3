"""Synchronous synthetic ATA command layer, NOT SATA FIS/MMIO or NCQ.

Standard command numbers cross-checked with Linux hdreg.h where available.
ATA status is produced only at this abstract device boundary. No USB GOOD
status is inferred. No hardware health values are invented.
"""
from dataclasses import dataclass
from .media import Media,MediaError,SECTOR

READ=0x20
READ_DMA=0xc8
WRITE=0x30
WRITE_DMA=0xca
READ_EXT=0x24
READ_DMA_EXT=0x25
WRITE_EXT=0x34
WRITE_DMA_EXT=0x35
WRITE_DMA_FUA_EXT=0x3d
DSM=0x06
FLUSH=0xe7
FLUSH_EXT=0xea
IDENTIFY=0xec
SET_FEATURES=0xef
SMART=0xb0
ABRT=0x04
IDNF=0x10
UNC=0x40
SUCCESS=0x50
ERROR=0x51

@dataclass(frozen=True)
class Request:
    opcode: int
    lba: int=0
    count: int=1
    feature: int=0
    data: bytes=b''
    def __post_init__(self):
        for v,limit in ((self.opcode,255),(self.lba,(1<<48)-1),(self.count,65535),(self.feature,65535)):
            if type(v) is not int or not 0<=v<=limit:
                raise ValueError('invalid taskfile field')
        if type(self.data) is not bytes:
            raise ValueError('immutable payload required')

@dataclass(frozen=True)
class Result:
    status: int|None
    error: int|None=0
    data: bytes=b''
    detail: str=''
    @property
    def ok(self):
        return self.status==SUCCESS and self.error==0

def good(data=b''):
    return Result(SUCCESS,0,data)

def bad(code=ABRT,detail='unsupported-command'):
    return Result(ERROR,code,detail=detail)

def no_link(detail):
    return Result(None,None,detail=detail)

def checksum(data):
    data[-1]=(-sum(data[:-1]))&255
    return bytes(data)

class AtaDevice:
    """Explicit command-level capabilities; 512-byte logical sectors only."""
    def __init__(self,media,*,rpm=None,smart=True):
        if not isinstance(media,Media) or type(smart) is not bool:
            raise ValueError('invalid virtual ATA device')
        if rpm is None:
            rpm=1 if media.kind=='ssd' else 0
        if type(rpm) is not int or not (rpm in (0,1) or 0x401<=rpm<=0xfffe):
            raise ValueError('invalid rotation rate')
        if (media.kind=='ssd' and rpm!=1) or (media.kind!='ssd' and rpm==1):
            raise ValueError('rotation disagrees with explicit medium kind')
        self.media=media
        self.rpm=rpm
        self.smart_supported=smart
        self.smart_enabled=smart

    def _identify(self):
        data=bytearray(SECTOR)
        def word(n,v):data[2*n:2*n+2]=v.to_bytes(2,'little')
        def words(n,count,v):
            for i in range(count):word(n+i,(v>>(16*i))&65535)
        def string(n,count,s):
            b=s.encode('ascii')[:2*count].ljust(2*count,b' ')
            for i in range(count):word(n+i,int.from_bytes(b[2*i:2*i+2],'big'))
        word(0,0x0040)
        string(10,10,self.media.identity[:20].upper())
        string(23,4,'EMU1')
        string(27,20,'ORICO VIRTUAL '+self.media.kind.upper())
        word(49,0x0300)
        words(60,2,min(self.media.sectors,0x0fffffff))
        word(82,0x20|int(self.smart_supported))
        word(83,0x7400)
        word(84,0x4040)
        word(85,(0x20 if self.media.cache else 0)|int(self.smart_enabled))
        word(86,0x7400)
        word(87,0x4040)
        words(100,4,self.media.sectors)
        word(106,0x4000)
        if self.media.trim_supported:
            word(105,1)
            word(169,1)
        word(217,self.rpm)
        data[510]=0xa5
        return checksum(data)

    def execute(self,req):
        if not isinstance(req,Request):
            raise TypeError('Request required')
        if not self.media.online:
            return no_link('offline')
        op=req.opcode
        n=req.count or 65536
        if op in (READ,READ_DMA,WRITE,WRITE_DMA):
            if req.count>255:return bad(detail='28-bit-count')
            n=req.count or 256
            if req.lba+n>1<<28:return bad(IDNF,'28-bit-bounds')
        try:
            if op in (READ,READ_DMA,READ_EXT,READ_DMA_EXT):
                if req.data:return bad(detail='unexpected-data')
                return good(self.media.read(req.lba,n))
            if op in (WRITE,WRITE_DMA,WRITE_EXT,WRITE_DMA_EXT,WRITE_DMA_FUA_EXT):
                if len(req.data)!=n*SECTOR:return bad(detail='transfer-length')
                self.media.write(req.lba,req.data,fua=op==WRITE_DMA_FUA_EXT)
                return good()
            if op==DSM:
                # A bounded, single 512-byte DSM/TRIM payload.
                if req.feature!=1 or req.count!=1 or len(req.data)!=SECTOR:
                    return bad(detail='unsupported-dsm-shape')
                ranges=[]
                for i in range(0,SECTOR,8):
                    d=req.data[i:i+8];count=int.from_bytes(d[6:],'little')
                    if count:ranges.append((int.from_bytes(d[:6],'little'),count))
                self.media.trim_ranges(ranges)
                return good()
            if req.data:return bad(detail='unexpected-data')
            if op in (FLUSH,FLUSH_EXT):
                self.media.flush();return good()
            if op==IDENTIFY:return good(self._identify())
            if op==SET_FEATURES and req.feature in (0x02,0x82):
                self.media.set_cache(req.feature==0x02);return good()
            if op==SMART:
                if not self.smart_supported or (req.lba>>8)&0xffff!=0xc24f:
                    return bad(detail='smart-disabled-or-signature')
                if req.feature in (0xd8,0xd9):
                    self.smart_enabled=req.feature==0xd8;return good()
                if req.feature==0xd0 and self.smart_enabled:
                    # Synthetic revision 1, empty vendor-specific attribute table.
                    # No health threshold verdict and no fabricated attributes.
                    data=bytearray(SECTOR);data[0]=1
                    return good(checksum(data))
            return bad()
        except MediaError as e:
            if e.code in ('offline','timeout','persistent-io-error'):
                return no_link(e.code)
            return bad({'bounds':IDNF,'uncorrectable':UNC}.get(e.code,ABRT),e.code)

class DualPorts:
    """Two distinct explicit physical port indices, not logical LUN mapping."""
    def __init__(self,port0=None,port1=None):
        self.ports=(port0,port1)
        if any(p is not None and not isinstance(p,AtaDevice) for p in self.ports):
            raise ValueError('invalid port device')
        if port0 is not None and port1 is not None and (port0.media is port1.media or port0.media.identity==port1.media.identity):
            raise ValueError('ports require distinct media identities')
    def execute(self,port,request):
        if type(port) is not int or port not in (0,1):
            raise ValueError('invalid physical port')
        device=self.ports[port]
        return device.execute(request) if device is not None else no_link('no-device')
