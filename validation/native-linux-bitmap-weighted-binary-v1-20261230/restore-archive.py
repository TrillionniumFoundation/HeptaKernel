#!/usr/bin/env python3
"""Reassemble the byte-exact retained archive from its checked Git parts."""
from pathlib import Path
import argparse
import hashlib
import json
import os
import tempfile


def read_parts(directory):
    descriptor=json.loads((directory/'archive-parts.json').read_text())
    assert descriptor['schema']=='heptakernel.exact-archive-parts.v1'
    assert descriptor['archive_name']=='raw-evidence.tar.xz'
    assert descriptor['archive_bytes']==24166316
    assert descriptor['archive_sha256']=='deb61780be1e0bdc15d63eaed2937366413818a05dc5c5ab91aa4d2c27a1f3e3'
    pieces=[];position=0
    assert len(descriptor['parts'])==3
    for index,record in enumerate(descriptor['parts'],1):
        assert record['name']==f'raw-evidence.tar.xz.part{index:03d}'
        assert record['offset']==position
        path=directory/record['name'];assert path.is_file() and not path.is_symlink()
        raw=path.read_bytes()
        assert len(raw)==record['bytes'] and hashlib.sha256(raw).hexdigest()==record['sha256']
        pieces.append(raw);position+=len(raw)
    result=b''.join(pieces)
    assert len(result)==descriptor['archive_bytes']
    assert hashlib.sha256(result).hexdigest()==descriptor['archive_sha256']
    return result,descriptor


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path)
    args=parser.parse_args();directory=Path(__file__).resolve().parent
    raw,descriptor=read_parts(directory)
    target=args.output if args.output is not None else directory/descriptor['archive_name']
    assert not target.is_symlink(), 'Refuse a symlink destination'
    if target.exists():
        assert target.is_file() and target.read_bytes()==raw, 'Existing destination differs'
        created=False
    else:
        target.parent.mkdir(parents=True,exist_ok=True)
        temporary=None
        try:
            with tempfile.NamedTemporaryFile(dir=target.parent,prefix='.archive-assembly-',delete=False) as handle:
                temporary=Path(handle.name);handle.write(raw);handle.flush();os.fsync(handle.fileno())
            temporary.chmod(0o644)
            # Linking creates the destination without overwriting a racing file.
            os.link(temporary,target);created=True
        finally:
            if temporary is not None:temporary.unlink(missing_ok=True)
    print(json.dumps(dict(status='ARCHIVE_ASSEMBLY_PASS',output=str(target.resolve()),
        created=created,bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
        full_capsule_restoration_tested=False,new_native_calls=0,new_compilers=0,new_guests=0),sort_keys=True))


if __name__=='__main__':main()
