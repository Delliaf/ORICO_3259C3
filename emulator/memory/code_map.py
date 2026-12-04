"""Explicit immutable CPU CODE address map. No automatic silicon mapping."""
from dataclasses import dataclass
import hashlib
import json

@dataclass(frozen=True)
class Segment:
    start: int
    length: int
    source: str
    data: bytes | None = None  # None is explicit unresolved mask ROM
    def __post_init__(self):
        if type(self.start) is not int or type(self.length) is not int or not 0 <= self.start < 65536 or not 1 <= self.length <= 65536-self.start:
            raise ValueError('invalid CODE interval')
        if not isinstance(self.source,str) or not self.source.strip():
            raise ValueError('CODE source required')
        if self.data is not None and (type(self.data) is not bytes or len(self.data)!=self.length):
            raise ValueError('invalid CODE bytes')

@dataclass(frozen=True)
class CodeMap:
    segments: tuple
    context: str
    def __post_init__(self):
        if type(self.segments) is not tuple or not self.segments or not isinstance(self.context,str) or not self.context.strip():
            raise ValueError('explicit CODE context and segments required')
        if any(not isinstance(s,Segment) for s in self.segments):
            raise ValueError('invalid CODE segment')
        end=0
        for s in sorted(self.segments,key=lambda x:x.start):
            if s.start<end:
                raise ValueError('overlapping CODE intervals')
            end=s.start+s.length

    def materialize(self):
        data=bytearray(65536)
        kinds=bytearray(65536)
        for s in self.segments:
            stop=s.start+s.length
            kinds[s.start:stop]=bytes([2 if s.data is None else 1])*s.length
            if s.data is not None:
                data[s.start:stop]=s.data
        return bytes(data),bytes(kinds)

    def digest(self):
        # Context and provenance distinguish bank/window and otherwise identical bytes.
        data,kinds=self.materialize()
        meta=json.dumps([self.context,[(s.start,s.length,s.source) for s in sorted(self.segments,key=lambda x:x.start)]],
                        ensure_ascii=True,separators=(',',':')).encode()
        return hashlib.sha256(b'ORICO-CODE-MAP-v1\0'+data+kinds+meta).hexdigest()

    @classmethod
    def image_view(cls,image,bank,window,*,start=0,limit=None,rom=()):
        code=image.code(bank,window)
        # W2 zero tail is not proven CODE or ROM. Keep unmapped by default.
        maximum=min(len(code),0xdf65) if window==2 else len(code)
        length=maximum if limit is None else limit
        if type(length) is not int or not 1<=length<=len(code):
            raise ValueError('invalid image view limit')
        source=f'{image.digest}:bank{bank}:window{window}'
        rom=tuple(rom)
        if any(not isinstance(s,Segment) or s.data is not None for s in rom):
            raise ValueError('rom must describe unresolved ranges')
        return cls((Segment(start,length,source,code[:length]),*rom),
                   f'experimental-image-view:{source}:base={start:04x}')
