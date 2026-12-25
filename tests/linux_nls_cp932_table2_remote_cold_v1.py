#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reconstruct only fixed remote CP932 table-fed ordinary artifacts and cold-replay all native values."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,ROOT,COMPILER_SHA,sha,run,Guard
from linux_string_write_native_v1 import WriteGuard
from linux_ordinary_graph_builder_v3 import build_graph
import argparse,hashlib,json,struct,tempfile,shutil,os
from pathlib import Path
FIXED='a1c890fe4564a3b9e073487f5f7b4e570312f449'
RECEIPT='validation/native-linux-nls-cp932-table2-values-v1-20261224/report.json'
SOURCE='src/linux_nls_cp932_table2_values_v1.hepta'
RECEIPT_SHA='6c3a12ddd5f98b05300e4da40df2dc2752341c8782c6f6fb2775cc4060d5b933'
RECEIPT_BLOB='f0100fd01ff423750d5051a13bc710f4f9008dd2'
SOURCE_BLOB='6f3623cd9f1b3a9ffe61460a717f2960eec45a98'
SIZE=262144;CAP=2*(1<<20)
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def fixed_bytes(repo,path,expected_blob):
    fields=run('git','-C',str(repo),'ls-tree',FIXED,'--',path).decode().strip().split()
    assert fields==['100644','blob',expected_blob,path],(path,fields)
    b=run('git','-C',str(repo),'show',FIXED+':'+path);assert blob(b)==expected_blob
    return b
def size_gate(d):
    n=sum(p.stat().st_blocks*512 for p in d.rglob('*'))+d.stat().st_blocks*512
    assert n<=CAP and shutil.disk_usage(ROOT).free>=int(5.3*(1<<30)) and os.statvfs(ROOT).f_favail>=70000
    return n
def main():
    p=argparse.ArgumentParser()
    for n in ('repo-tree','compiler','report'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();repo=a.repo_tree.resolve();comp=a.compiler.resolve()
    assert sha(comp.read_bytes())==COMPILER_SHA and shutil.disk_usage(ROOT).free>=int(5.3*(1<<30))+CAP and os.statvfs(ROOT).f_favail>=70000
    assert run('git','-C',str(repo),'rev-parse',FIXED).decode().strip()==FIXED
    oldraw=fixed_bytes(repo,RECEIPT,RECEIPT_BLOB);assert sha(oldraw)==RECEIPT_SHA;old=json.loads(oldraw)
    source=fixed_bytes(repo,SOURCE,SOURCE_BLOB);assert sha(source)==old['source_sha256'];assert old['native_actual_calls']==262144 and old['original_C_actual_calls']==786432
    paths={SOURCE:dict(git_blob=SOURCE_BLOB,sha256=sha(source),bytes=len(source)),RECEIPT:dict(git_blob=RECEIPT_BLOB,sha256=sha(oldraw),bytes=len(oldraw))}
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);(d/'source.hepta').write_bytes(source);(d/'prior.json').write_bytes(oldraw)
        tables={};allocated=[size_gate(d)]
        for name in ('encode','decode'):
            records=[]
            for i,item in enumerate(old['table_shards'][name]):
                path=item['path'];assert path==f'tests/fixtures/linux_nls_cp932_table2_v1/{name}-{i:02d}.bin'
                b=fixed_bytes(repo,path,item['git_blob']);assert sha(b)==item['sha256'] and len(b)==item['bytes']==65536
                (d/f'{name}-{i}.bin').write_bytes(b);records.append(b);paths[path]=dict(git_blob=item['git_blob'],sha256=sha(b),bytes=len(b))
            tables[name]=b''.join(records);assert len(tables[name])==SIZE and sha(tables[name])==old['table_identity'][name]
            allocated.append(size_gate(d))
        assert len(paths)==10
        roster=[dict(module='linux_nls_cp932_table2_values_v1',source=source,source_sha256=old['source_sha256'],object_sha256=old['object_sha256'])]
        (d/'native').mkdir();fs,g=build_graph(comp,roster,d/'native',2,0);allocated.append(size_gate(d))
        digest=hashlib.sha256();calls=0;poisons=(b'\xa5\x5a',b'\x5a\xa5')
        for kind in ('encode','decode'):
            table=tables[kind];inp=None;q=Guard(table,True);z=[WriteGuard(poisons[0],False),WriteGuard(poisons[0],True)]
            try:
                for v in range(65536):
                    status,mask,b0,b1=table[v*4:v*4+4]
                    expected=status if status<128 else (status-256)&MASK
                    inp=Guard(v.to_bytes(2,'big'),bool(v&1)) if kind=='decode' else None
                    try:
                        for po in poisons:
                            out=z[v&1];C.memmove(out.pointer,po,2);pos=out.pointer-out.start;out.before=out.before[:pos]+po+out.before[pos+2:]
                            if kind=='encode':got=fs['native_linux_nls_cp932_table2_encode_v1'](out.pointer,2,q.pointer,SIZE,v)
                            else:got=fs['native_linux_nls_cp932_table2_decode_v1'](inp.pointer,2,out.pointer,2,q.pointer,SIZE)
                            want=bytes((b0 if mask&1 else po[0],b1 if mask&2 else po[1]))
                            assert got==expected;out.check(want);calls+=1;digest.update(struct.pack('<QH',got,v)+want)
                    finally:
                        if inp:inp.close()
            finally:
                q.close()
                for out in z:out.close()
        assert calls==old['native_actual_calls'] and digest.hexdigest()==old['result_stream_sha256'];allocated.append(size_gate(d))
        report=dict(status='PASS_FIXED_REMOTE_ANONYMOUS_NATIVE_REPLAY',fixed_remote_commit=FIXED,fixed_receipt_sha256=sha(oldraw),fixed_git_artifacts=paths,compiler_sha256=COMPILER_SHA,source_sha256=sha(source),object_sha256=old['object_sha256'],table_identity=old['table_identity'],actual_native_calls=calls,actual_original_C_calls_this_run=0,prior_original_C_calls=old['original_C_actual_calls'],native_stream_sha256=digest.hexdigest(),graph=g,temporary_budget_bytes=CAP,temporary_allocated_max_bytes=max(allocated),scope='Cold temporary reconstruction of exactly 10 fixed remote Git blobs (source, eight ordinary derived table shards, prior receipt); no checkout and no local working-tree source or table substitution. Actual pinned HIA compile/link and every fixed-bound-two anonymous numeric value with two poison conditions. Prior original C exact table qualification separately retained, not rerun. Host table verification remains necessary; no static OBJECT/registered NLS, actual path/FS/security state or kernel.')
        a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print('fixed artifacts',len(paths),'native calls',calls,'allocated',max(allocated))
if __name__=='__main__':main()
