#!/usr/bin/env python3
"""Restore the one original archive from ordered, checksum-bound parts."""
from pathlib import Path
import argparse,hashlib,json,os,stat

def require(ok,message):
    if not ok:raise ValueError(message)

def read_file(path):
    require(path.is_file() and not path.is_symlink(),'regular file required')
    raw=path.read_bytes()
    return raw,dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),mode=stat.S_IMODE(path.stat().st_mode))

def same_bytes(actual,expected):
    return all(actual[k]==expected[k] for k in ('bytes','sha256'))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--directory',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True)
    a=p.parse_args()
    d=a.directory.resolve(strict=True)
    m=json.loads((d/'parts.json').read_bytes())
    require(m['schema']=='heptakernel.default104-v3.archive-parts.v1' and m['chunk_size']==8388480,'parts schema')
    require(same_bytes(read_file(Path(__file__).resolve())[1],m['restorer']),'restorer identity')
    require(same_bytes(read_file(d/'manifest.json')[1],m['source_manifest']),'source manifest identity')
    require(m['archive_name']=='raw-evidence.tar.xz' and type(m['parts']) is list and m['parts'],'archive identity')
    require(a.output.is_absolute() and a.output.resolve()==a.output and not os.path.lexists(a.output),'fresh absolute output required')
    total=0
    digest=hashlib.sha256()
    with a.output.open('xb') as target:
        os.chmod(a.output,m['archive']['mode'])
        for i,part in enumerate(m['parts']):
            require(part['name']=='raw-evidence.tar.xz.part-'+str(i).zfill(3) and part['offset']==total,'part name/order/offset')
            raw,actual=read_file(d/part['name'])
            require(same_bytes(actual,part) and 0<len(raw)<=m['chunk_size'],'part bytes')
            require(i==len(m['parts'])-1 or len(raw)==m['chunk_size'],'non-final part length')
            target.write(raw)
            digest.update(raw)
            total+=len(raw)
        target.flush()
        os.fsync(target.fileno())
    require(total==m['archive']['bytes'] and digest.hexdigest()==m['archive']['sha256'],'whole archive stream')
    _,actual=read_file(a.output)
    require(same_bytes(actual,m['archive']) and actual['mode']==m['archive']['mode'],'whole output readback')
    print(json.dumps(dict(status='EXACT_ARCHIVE_RESTORED',output=str(a.output),archive=actual,parts=len(m['parts'])),sort_keys=True))

if __name__=='__main__':main()
