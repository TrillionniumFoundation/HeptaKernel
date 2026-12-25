#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify exact UTF-8 JSON evidence restoration without executing any target."""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath

def digest(b):
    return hashlib.sha256(b).hexdigest()

def git_blob(b):
    return hashlib.sha1(f'blob {len(b)}\0'.encode('ascii')+b).hexdigest()

def strict_json(text):
    def pairs(items):
        obj={}
        for key,value in items:
            if key in obj:
                raise ValueError('duplicate JSON key')
            obj[key]=value
        return obj
    def constant(name):
        raise ValueError('nonfinite JSON value')
    return json.loads(text,object_pairs_hook=pairs,parse_constant=constant)

def verify(root, receipt):
    root=root.resolve(strict=True)
    doc=strict_json(receipt.read_text(encoding='utf-8'))
    status=doc.get('status')
    if status=='PASS_SEVEN_EXACT_REMOTE_JSON_RESTORATIONS':
        expected=7
    elif status=='PASS_EXACT_REMOTE_JSON_RESTORATIONS':
        expected=doc.get('expected_reports')
        if type(expected) is not int or not 1<=expected<=1000:
            raise ValueError('invalid declared report count')
    else:
        raise ValueError('unsupported receipt status')
    rows=doc.get('remote_reports')
    if not isinstance(rows,list) or len(rows)!=expected:
        raise ValueError('unexpected report roster')
    found=set()
    compact_total=0
    restored_total=0
    for row in rows:
        rel=row['path'];p=PurePosixPath(rel)
        if not p.parts or p.as_posix()!=rel or p.is_absolute() or '..' in p.parts or rel in found or p.parts[0]!='validation':
            raise ValueError('invalid or duplicate report path')
        found.add(rel)
        file=(root/p).resolve(strict=True)
        if not file.is_relative_to(root) or not file.is_file():
            raise ValueError('report path outside evidence root')
        b=file.read_bytes()
        if (len(b),digest(b),git_blob(b))!=(row['compact_bytes'],row['compact_sha256'],row['compact_git_blob']):
            raise ValueError('compact identity mismatch: '+rel)
        raw=(json.dumps(strict_json(b.decode('utf-8')),sort_keys=True,indent=2,allow_nan=False)+'\n').encode('utf-8')
        if (len(raw),digest(raw))!=(row['restored_bytes'],row['restored_sha256']):
            raise ValueError('restored identity mismatch: '+rel)
        compact_total+=len(b);restored_total+=len(raw)
    if (compact_total,restored_total)!=(doc['compact_total_bytes'],doc['restored_total_bytes']):
        raise ValueError('aggregate bytes mismatch')
    return {'status':'PASS_EXACT_EVIDENCE_RESTORATION','reports':len(found),'compact_bytes':compact_total,'restored_bytes':restored_total,'target_executions':0}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root',type=Path,required=True)
    p.add_argument('--receipt',type=Path,required=True)
    a=p.parse_args()
    print(json.dumps(verify(a.root,a.receipt),sort_keys=True))
if __name__=='__main__':
    main()
