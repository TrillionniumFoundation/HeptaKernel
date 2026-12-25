#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify ordered UTF-8 JSON evidence parts, no target execution."""
import argparse
import json
import re
from pathlib import Path
from verify_ordinary_compact_evidence import digest,git_blob,strict_json

def identity(b):
    return {'bytes':len(b),'sha256':digest(b),'git_blob':git_blob(b)}

def check_bytes(b,pin,label):
    if identity(b)!={k:pin[k] for k in ('bytes','sha256','git_blob')}:
        raise ValueError('evidence identity mismatch: '+label)

def verify(format_path):
    path=format_path.resolve(strict=True)
    root=path.parent
    fmt=strict_json(path.read_text(encoding='utf-8'))
    reports=fmt.get('reports')
    if not isinstance(reports,dict) or not 1<=len(reports)<=64:
        raise ValueError('invalid report roster')
    out={}
    used=set()
    for name,row in reports.items():
        if not isinstance(name,str) or not re.fullmatch(r'[A-Za-z0-9_-]+',name):
            raise ValueError('invalid report name')
        parts=row['ordered_parts']
        if not isinstance(parts,list) or not 1<=len(parts)<=100:
            raise ValueError('invalid part count')
        data=[]
        for i,part in enumerate(parts):
            filename=part['path']
            if filename!=f'{name}.part-{i:02d}.txt' or filename in used:
                raise ValueError('invalid part order or path')
            used.add(filename)
            f=(root/filename).resolve(strict=True)
            if f.parent!=root or not f.is_file():
                raise ValueError('part outside report directory')
            b=f.read_bytes()
            check_bytes(b,part,filename)
            data.append(b)
        compact=b''.join(data)
        check_bytes(compact,row['compact'],name+' compact')
        raw=(json.dumps(strict_json(compact.decode('utf-8')),sort_keys=True,indent=2,allow_nan=False)+'\n').encode('utf-8')
        check_bytes(raw,row['raw'],name+' raw')
        out[name]={'parts':len(parts),'compact':identity(compact),'raw':identity(raw)}
    return {'status':'PASS_EXACT_CHUNKED_EVIDENCE_RESTORATION','reports':out,'target_executions':0}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--format',type=Path,required=True)
    a=p.parse_args()
    print(json.dumps(verify(a.format),sort_keys=True))
if __name__=='__main__':
    main()
