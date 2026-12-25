#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read-only lexical hints for a fixed roster of ordinary scalar source texts."""
import argparse,hashlib,json,re
from pathlib import Path,PurePosixPath

def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(f'blob {len(b)}\0'.encode()+b).hexdigest()

def audit_text(text):
    unused=[];constant=[];expression=[];functions=0
    for f in re.finditer(r'^fn ([A-Za-z0-9_]+)\([^\n]*\n(.*?)^end$',text,re.M|re.S):
        functions+=1;name,body=f.group(1),f.group(2)
        for v,op in re.findall(r'^  ([A-Za-z_][A-Za-z0-9_]*):[A-Za-z0-9_]+ = ([A-Za-z0-9_.]+)\(',body,re.M):
            if len(re.findall(r'\b'+re.escape(v)+r'\b',body))==1:
                unused.append({'function':name,'value':v,'op':op})
        for b in re.finditer(r'^block (\w+)\([^\n]*\n(.*?)(?=^block |\Z)',body,re.M|re.S):
            label,lines=b.group(1),b.group(2)
            constants={};expressions={}
            for v,typ,expr in re.findall(r'^  (\w+):(\w+) = ([^\n]+)',lines,re.M):
                exact=re.fullmatch(r'const\(\) \{"value":(\d+)\}',expr)
                if exact:
                    k=(typ,exact.group(1))
                    if k in constants:
                        constant.append({'function':name,'block':label,'prior':constants[k],'duplicate':v,'type':typ,'value':exact.group(1)})
                    else:constants[k]=v
                elif not expr.startswith(('call(','const(')):
                    k=(typ,expr)
                    if k in expressions:
                        expression.append({'function':name,'block':label,'prior':expressions[k],'duplicate':v,'type':typ,'expression':expr})
                    else:expressions[k]=v
    if not functions:raise ValueError('no recognized text functions')
    return {'functions':functions,'lexically_unused_assignments':unused,'same_block_duplicate_constants':constant,'same_block_duplicate_expressions':expression}

def audit(root,manifest):
    root=root.resolve(strict=True);d=json.loads(manifest.read_text(encoding='utf-8'))
    if d.get('schema')!='ordinary-scalar-source-lexical-roster-v1':raise ValueError('unsupported roster')
    rows=d.get('files')
    if not isinstance(rows,list) or not 1<=len(rows)<=128:raise ValueError('invalid roster')
    out=[];seen=set()
    for r in rows:
        rel=r['path'];p=PurePosixPath(rel)
        if p.as_posix()!=rel or len(p.parts)!=2 or p.parts[0]!='src' or not p.name.endswith('.hepta') or rel in seen:
            raise ValueError('invalid or duplicate scalar source path')
        seen.add(rel);f=(root/p).resolve(strict=True)
        if not f.is_relative_to(root) or not f.is_file():raise ValueError('source path outside roster root')
        b=f.read_bytes()
        if (sha(b),blob(b))!=(r['sha256'],r['git_blob']):raise ValueError('source identity mismatch: '+rel)
        out.append({'path':rel,'sha256':sha(b),'git_blob':blob(b),**audit_text(b.decode('utf-8'))})
    return {'status':'PASS_FIXED_ORDINARY_LEXICAL_ROSTER_AUDIT','source_commit':d['source_commit'],'files':out,'target_executions':0,
            'hint_only':'Lexical hints are not an IR proof. Verify scopes, effects and complete original graph before any candidate source change or actual invocation.'}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root',type=Path,required=True);p.add_argument('--manifest',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args()
    result=audit(a.root,a.manifest);a.report.write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
if __name__=='__main__':main()
