"""Bounded immutable owner-local input snapshot for the registered builder."""
import hashlib
import io
import os
from pathlib import Path, PurePosixPath
import stat
import zipfile

SIZE=0x80000
MAX_ARCHIVE=8*1024*1024
MAX_MEMBERS=64
NAMES={'orico_spi_1.bin':SIZE,'orico_spi_2.bin':SIZE,'orico_header.bin':512}

def require(ok,message):
    if not ok: raise ValueError(message)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def read_snapshot(path):
    path=Path(path)
    require(path.is_file(),'input must be a regular file')
    with path.open('rb') as f:
        info=os.fstat(f.fileno())
        require(stat.S_ISREG(info.st_mode) and 0<info.st_size<=MAX_ARCHIVE,'input file size/type')
        data=f.read(MAX_ARCHIVE+1)
        require(len(data)==info.st_size<=MAX_ARCHIVE,'input changed or exceeded size limit')
    return data

def decode_snapshot(data,expected):
    require(type(data) is bytes and 0<len(data)<=MAX_ARCHIVE,'snapshot size/type')
    kind='raw';matches=False
    if zipfile.is_zipfile(io.BytesIO(data)):
        kind='zip'
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            infos=z.infolist()
            require(3<=len(infos)<=MAX_MEMBERS,'ZIP member count')
            seen=set(); members={}
            for info in infos:
                name=info.filename
                rel=PurePosixPath(name)
                require(name and not rel.is_absolute() and '..' not in rel.parts and '\\' not in name
                        and ':' not in name and not any(ord(ch)<32 for ch in name)
                        and rel.as_posix()==name.rstrip('/') and name not in seen,'invalid or duplicate ZIP path')
                seen.add(name)
                mode=stat.S_IFMT(info.external_attr>>16)
                require(not (info.flag_bits&1),'encrypted ZIP member')
                if info.is_dir():
                    require(info.file_size==0 and mode in (0,stat.S_IFDIR),'invalid ZIP directory')
                    continue
                require(mode in (0,stat.S_IFREG) and info.compress_type in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED),
                        'invalid ZIP member type or compression')
                key=rel.name
                require(key in NAMES and key not in members and info.file_size==NAMES[key],'unexpected, duplicate or wrong-size ZIP payload')
                members[key]=z.read(info)
            require(set(members)==set(NAMES),'missing ZIP payload')
            raw=members['orico_spi_1.bin']
            require(raw==members['orico_spi_2.bin'],'independent dumps differ')
            require(raw[:512]==members['orico_header.bin'],'header mismatch')
            matches=True
    else:
        raw=data
    require(len(raw)==SIZE and sha(raw)==expected,'unexpected baseline SHA-256 or size')
    return raw,{'sha256':expected,'size':len(raw),'input_kind':kind,'input_file_sha256':sha(data),
                'input_file_size':len(data),'two_dump_and_header_match':matches,
                'physical_backup_confirmed':False}

def load(path,expected):
    return decode_snapshot(read_snapshot(path),expected)
