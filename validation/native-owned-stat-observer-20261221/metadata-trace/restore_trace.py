#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reassemble lossless XZ trace parts and reconstruct the exact original gzip."""
import argparse,gzip,hashlib,io,json,lzma,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Trace restoration requires assertions')
def sha(path):
    h=hashlib.sha256()
    with Path(path).open('rb') as f:
        for block in iter(lambda:f.read(1024*1024),b''):h.update(block)
    return h.hexdigest()
def main():
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();root=Path(__file__).resolve().parent
    encoding=json.loads((root/'trace-encoding.json').read_bytes())
    parts=json.loads((root/'trace-parts.json').read_bytes())
    output=args.output.resolve();assert not output.exists()
    packed=bytearray()
    for row in parts['parts']:
        name=row['name'];assert Path(name).name==name
        path=root/name;assert path.stat().st_size==row['bytes'] and sha(path)==row['sha256']
        packed.extend(path.read_bytes())
    assert len(packed)==encoding['packed_xz']['bytes']
    assert hashlib.sha256(packed).hexdigest()==encoding['packed_xz']['sha256']
    header=encoding['gzip_header'];digest=hashlib.sha256();count=lines=0
    with output.open('xb') as dest:
        with gzip.GzipFile(filename=header['filename'],mode='wb',fileobj=dest,
                           mtime=header['mtime'],compresslevel=header['compression_level']) as encoded:
            with io.TextIOWrapper(encoded,encoding='utf-8',newline='') as writer:
                with lzma.open(io.BytesIO(packed),'rt',encoding='utf-8',newline='') as source:
                    for line in source:
                        raw=line.encode();digest.update(raw);count+=len(raw);lines+=1;writer.write(line)
    assert dict(bytes=count,sha256=digest.hexdigest(),lines=lines)==encoding['raw_jsonl']
    original=encoding['original_gzip']
    assert output.stat().st_size==original['bytes'] and sha(output)==original['sha256']
    print(json.dumps(dict(status='PASS',output=str(output),bytes=original['bytes'],sha256=original['sha256'],lines=lines)))
if __name__=='__main__':main()
