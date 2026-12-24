#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay unchanged ordinary v9 verifier using only two exact remote source sets."""
import argparse
import hashlib as H
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]
MANIFEST=ROOT/'compatibility/native-linux-blk-remote-joint-v9-inputs.json'
BLOCK='675af1efb936b09742476d5f88e436c5bf6adcbe'
MATH='710bb87c011f04a1c191ff86436854a29d489a4f'
PIN='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
LOCK='compatibility/native-linux-blk-provider-closure-v9.json'
VERIFIER='tests/test_linux_blk_provider_closure_v9_native.py'
HISTORICAL='validation/native-linux-blk-provider-closure-v9-20261224/receipt.json'
def sha(b):return H.sha256(b).hexdigest()
def ident(b):return {'bytes':len(b),'sha256':sha(b),'git_blob_sha1':H.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def check(ok,reason):
    if not ok:raise ValueError(reason)
def verify(stage,manifest,overrides=None):
    overrides=overrides or {}
    check(manifest['block_commit']==BLOCK and manifest['math_commit']==MATH,'remote source commits')
    entries={x['path']:x for x in manifest['files']}
    check(len(entries)==manifest['file_count']==45,'input roster')
    actual={str(p.relative_to(stage)) for p in stage.rglob('*') if p.is_file()}
    check(actual==set(entries),'clean stage file roster')
    check(not any(p.is_symlink() for p in stage.rglob('*')),'clean stage symlink')
    for rel,e in entries.items():
        check(e['commit']==(MATH if rel.startswith('external/') else BLOCK),'wrong input commit: '+rel)
        check(e['remote_path']==('src/'+Path(rel).name if rel.startswith('external/') else rel),'wrong remote path: '+rel)
        b=overrides.get(rel,(stage/rel).read_bytes())
        check(ident(b)=={k:e[k] for k in ('bytes','sha256','git_blob_sha1')},'input identity: '+rel)
    lock=json.loads((stage/LOCK).read_text())
    closure={e['source']:e for e in lock['entries']}
    check(len(closure)==25,'closure object roster')
    provider_roster={}
    for e in lock['entries']:
        key=e['source'] if not e.get('external_provider') else 'external/'+Path(e['source']).name
        check(entries[key]['sha256']==e['source_sha256'],'closure source identity: '+key)
        if e.get('external_provider'):
            check(entries[key]['git_blob_sha1']==e['repository_blob'],'canonical math source blob: '+key)
            provider_roster[e['external_provider']]=key
    check(set(provider_roster)=={'div_u64','div64_u64','wide'},'math input roster')
    history=(stage/HISTORICAL).read_bytes();r=json.loads(history)
    check(r['status']=='PASS' and r['qualified_objects']==25 and r['qualified_exports']==34 and r['qualified_direct_relocations']==21,'historical closure status')
    check(r['lock_sha256']==sha((stage/LOCK).read_bytes()),'historical closure lock identity')
    return entries,lock,history,provider_roster

def main():
    p=argparse.ArgumentParser()
    for key in ('stage','compiler','build','output'):p.add_argument('--'+key,required=True,type=Path)
    a=p.parse_args();stage=a.stage.resolve();compiler=a.compiler.resolve();build=a.build.resolve();out=a.output.resolve()
    manifest_bytes=MANIFEST.read_bytes();manifest=json.loads(manifest_bytes)
    check(sha(compiler.read_bytes())==PIN,'ordinary compiler identity')
    check(not build.exists() and not out.exists(),'fresh replay directories required')
    entries,lock,historical,providers=verify(stage,manifest)
    controls=[]
    for label,rel in (('changed_remote_math_source',providers['div_u64']),('changed_remote_verifier',VERIFIER)):
        try:verify(stage,manifest,{rel:(stage/rel).read_bytes()+b'\n'})
        except ValueError as e:check('input identity: '+rel in str(e),'wrong refusal');controls.append(label)
        else:raise ValueError('drift accepted')
    check(not build.exists() and not out.exists(),'pre-build drift refusals')
    env=os.environ.copy();env.pop('PYTHONPATH',None);env['PYTHONNOUSERSITE']='1'
    cmd=[sys.executable,'-B',str(stage/VERIFIER),'--compiler',str(compiler),'--build',str(build),
         '--div-u64-provider',str(stage/providers['div_u64']),'--div64-u64-provider',str(stage/providers['div64_u64']),
         '--wide-provider',str(stage/providers['wide'])]
    res=subprocess.run(cmd,cwd=stage,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=180)
    out.mkdir(parents=True)
    (out/'terminal_stdout.txt').write_bytes(res.stdout);(out/'terminal_stderr.txt').write_bytes(res.stderr)
    check(res.returncode==0,'unchanged verifier terminal failure')
    observed=(build/'receipt.json').read_bytes();check(observed==historical,'historical exact receipt mismatch')
    actual=json.loads(observed)
    check(json.loads(res.stdout)==actual and not res.stderr,'terminal evidence mismatch')
    verify(stage,manifest)
    (out/'replayed_receipt.json').write_bytes(observed)
    result={'status':'PASS','scope':'clean remote two-head ordinary copied-value closure replay only',
            'remote_block_commit':BLOCK,'remote_math_commit':MATH,'input_count':len(entries),
            'block_input_count':42,'math_input_count':3,
            'manifest_sha256':sha(manifest_bytes),'remote_verifier_git_blob':entries[VERIFIER]['git_blob_sha1'],
            'remote_verifier_sha256':entries[VERIFIER]['sha256'],'compiler_sha256':PIN,
            'ordinary_verifier_unchanged':True,'input_roster_immutable_before_after':True,
            'local_existing_sources_used':False,'exit_code':res.returncode,'stderr_bytes':len(res.stderr),
            'stdout_sha256':sha(res.stdout),'historical_receipt_git_blob':entries[HISTORICAL]['git_blob_sha1'],
            'historical_receipt_sha256':sha(historical),'actual_receipt_sha256':sha(observed),
            'exact_historical_receipt_match':True,'prebuild_drift_refusals':controls,
            'verified_objects':[{'source':e['source'],'source_sha256':e['source_sha256'],
                                 'object_sha256':e['object_sha256'],'imports':e['imports'],
                                 'exports':e['exports']} for e in lock['entries']],
            'actual_objects':actual['qualified_objects'],'actual_exports':actual['qualified_exports'],
            'actual_direct_relocations':actual['qualified_direct_relocations'],'linked_native_calls':actual['linked_native_calls'],
            'forward_link_sha256':actual['forward_link_sha256'],'reverse_link_sha256':actual['reverse_link_sha256'],
            'transcript_sha256':actual['transcript_sha256'],
            'live_block_devices_accessed':0,'production_integration':False}
    (out/'receipt.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
    print(json.dumps({k:v for k,v in result.items() if k!='verified_objects'},sort_keys=True))
if __name__=='__main__':main()
