# SPDX-License-Identifier: Apache-2.0
"""Bounded, deterministic portable ZIP transport (no archive execution)."""
import stat,tempfile,zipfile,shutil
from pathlib import Path
from .core import verify_bundle,need,name,sha
MAX_FILES=4097
MAX_FILE=64*1024*1024
MAX_TOTAL=256*1024*1024+16*1024*1024
def pack(root,pin,destination):
    root=Path(root);destination=Path(destination)
    verify_bundle(root,pin)
    need(not destination.exists() and not destination.is_symlink(),'destination exists')
    need(not destination.resolve().is_relative_to(root.resolve()),'archive inside bundle')
    with tempfile.TemporaryDirectory(prefix='.evr-archive-',dir=destination.parent) as td:
        temp=Path(td)/'bundle.zip'
        with zipfile.ZipFile(temp,'x',compression=zipfile.ZIP_STORED) as z:
            for f in sorted(root.rglob('*')):
                if f.is_file():
                    i=zipfile.ZipInfo(f.relative_to(root).as_posix(),date_time=(1980,1,1,0,0,0));i.create_system=3;i.external_attr=(stat.S_IFREG|0o644)<<16
                    z.writestr(i,f.read_bytes(),compress_type=zipfile.ZIP_STORED)
        verify_bundle(root,pin)
        need(not destination.exists() and not destination.is_symlink(),'destination exists')
        temp.rename(destination)
    return {'status':'ARCHIVE_CREATED','manifestSha256':pin,'archiveSha256':sha(destination.read_bytes()),'bytes':destination.stat().st_size}
def unpack(archive,pin,destination):
    archive=Path(archive);destination=Path(destination)
    need(archive.is_file() and not archive.is_symlink() and archive.stat().st_size<=MAX_TOTAL+4*1024*1024,'archive size/type')
    need(not destination.exists() and not destination.is_symlink(),'destination exists')
    with tempfile.TemporaryDirectory(prefix='.evr-unpack-',dir=destination.parent) as td:
        stage=Path(td)/'bundle';stage.mkdir()
        with zipfile.ZipFile(archive) as z:
            info=z.infolist();need(0<len(info)<=MAX_FILES,'archive entry count')
            names=set();prefixes={};total=0
            for i in info:
                n=i.filename
                need(not i.is_dir() and (n=='manifest.json' or name(n)) and i.orig_filename==n and n not in names,'unsafe/duplicate archive path')
                kind=stat.S_IFMT(i.external_attr>>16);need(kind in (0,stat.S_IFREG),'nonregular archive entry')
                need(i.compress_type in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED) and not i.flag_bits&1,'unsupported archive encoding')
                total+=i.file_size;need(0<=i.file_size<=MAX_FILE and total<=MAX_TOTAL,'archive size limit')
                parts=n.split('/')
                for j in range(1,len(parts)+1):
                    p='/'.join(parts[:j]);k=p.lower();need(k not in prefixes or prefixes[k]==p,'archive case alias');prefixes[k]=p
                names.add(n)
            for n in names:
                parts=n.split('/')
                need(all('/'.join(parts[:j]) not in names for j in range(1,len(parts))),'file/directory collision')
            for i in info:
                p=stage/i.filename;p.parent.mkdir(parents=True,exist_ok=True)
                with z.open(i) as r,p.open('xb') as w:
                    remaining=i.file_size
                    while remaining:
                        b=r.read(min(65536,remaining));need(b,'truncated entry');w.write(b);remaining-=len(b)
                    need(not r.read(1),'entry longer than declared')
        result=verify_bundle(stage,pin)
        need(not destination.exists() and not destination.is_symlink(),'destination exists')
        stage.rename(destination)
        return result
