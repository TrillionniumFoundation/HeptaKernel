#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Clean remote-bounded replay of unchanged small copied-value extension."""
import argparse,hashlib as H,json,os,subprocess as S,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
MANIFEST=ROOT/'compatibility/native-linux-blk-remote-extension-v10-inputs.json'
BLOCK='cdcab6eee9200690dd887851ab82712a789f4fcf'
PIN='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
LOCK='compatibility/native-linux-blk-provider-extension-v10.json'
VERIFIER='tests/test_linux_blk_provider_extension_v10_native.py'
HISTORICAL='validation/native-linux-blk-provider-extension-v10-20261224/receipt.json'
def sha(b):return H.sha256(b).hexdigest()
def ident(b):return {'bytes':len(b),'sha256':sha(b),'git_blob_sha1':H.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def check(ok,why):
    if not ok:raise ValueError(why)
def verify(stage,manifest,overrides=None):
    overrides=overrides or {};entries={x['path']:x for x in manifest['files']}
    check(manifest['block_commit']==BLOCK and len(entries)==manifest['file_count']==24,'remote input roster')
    check({str(p.relative_to(stage)) for p in stage.rglob('*') if p.is_file()}==set(entries),'clean file roster')
    check(not any(p.is_symlink() for p in stage.rglob('*')),'symlinks prohibited')
    for path,e in entries.items():
        check(e['origin']=='github exact commit fetch','remote input origin')
        if not path.startswith('external/'):
            check(e['remote_path']==path and e['commit']==BLOCK,'block input commit')
        else:
            check(e['remote_path']=='src/'+Path(path).name,'provider path')
        raw=overrides.get(path,(stage/path).read_bytes());check(ident(raw)=={k:e[k] for k in ('bytes','sha256','git_blob_sha1')},'input identity '+path)
    lock=json.loads((stage/LOCK).read_text());check(len(lock['entries'])==14,'extension objects')
    providers={}
    for e in lock['entries']:
        path='external/'+Path(e['source']).name if 'external_provider' in e else e['source'];pin=entries[path]
        check(pin['sha256']==e['source_sha256'],'extension source SHA')
        if 'external_provider' in e:
            check(pin['commit']==e['repository_commit'] and pin['git_blob_sha1']==e['git_blob'],'external exact commit and blob');providers[e['external_provider']]=path
    check(set(providers)=={'div64','load','log','bit','wide','unaligned'},'six external providers')
    historical=(stage/HISTORICAL).read_bytes();r=json.loads(historical)
    check(r['status']=='PASS' and r['exact_objects']==14 and r['exact_exports']==52 and r['actual_direct_relocations']==15 and r['actual_linked_buffer_calls']==12000,'historical evidence')
    check(r['lock_sha256']==sha((stage/LOCK).read_bytes()),'historical lock')
    return entries,lock,providers,historical
def main():
    p=argparse.ArgumentParser()
    for k in ('stage','compiler','build','output'):p.add_argument('--'+k,type=Path,required=True)
    a=p.parse_args();stage=a.stage.resolve();comp=a.compiler.resolve();build=a.build.resolve();out=a.output.resolve()
    check(not build.exists() and not out.exists(),'fresh output paths');check(sha(comp.read_bytes())==PIN,'compiler identity')
    raw=MANIFEST.read_bytes();manifest=json.loads(raw);entries,lock,providers,old=verify(stage,manifest)
    controls=[]
    for key,path in [('changed_remote_provider',providers['unaligned']),('changed_remote_verifier',VERIFIER),('changed_remote_model','tests/test_linux_blk_zone_values_v1_native.py')]:
        try:verify(stage,manifest,{path:(stage/path).read_bytes()+b'\n'})
        except ValueError as e:check('input identity '+path==str(e),'wrong refusal');controls.append(key)
        else:raise AssertionError(key)
    check(not build.exists() and not out.exists(),'drift before compilation')
    env=os.environ.copy();env.pop('PYTHONPATH',None);env['PYTHONNOUSERSITE']='1'
    cmd=[sys.executable,'-B',str(stage/VERIFIER),'--compiler',str(comp),'--build',str(build)]
    for key,path in providers.items():cmd += ['--'+key,str(stage/path)]
    r=S.run(cmd,cwd=stage,env=env,capture_output=True,timeout=120)
    out.mkdir(parents=True);(out/'terminal_stdout.txt').write_bytes(r.stdout);(out/'terminal_stderr.txt').write_bytes(r.stderr)
    check(r.returncode==0,'unchanged verifier terminal failure')
    now=(build/'receipt.json').read_bytes();check(now==old,'historical byte identity');actual=json.loads(now);check(json.loads(r.stdout)==actual and not r.stderr,'terminal evidence')
    verify(stage,manifest);(out/'replayed_receipt.json').write_bytes(now)
    result={'status':'PASS','scope':'clean remote replay of separate small post-v9 copied-value extension only','block_commit':BLOCK,'remote_input_count':len(entries),'block_input_count':18,'external_input_count':6,'manifest_sha256':sha(raw),'remote_verifier_git_blob':entries[VERIFIER]['git_blob_sha1'],'remote_verifier_sha256':entries[VERIFIER]['sha256'],'compiler_sha256':PIN,'ordinary_verifier_unchanged':True,'input_roster_immutable_before_after':True,'local_existing_sources_used':False,'exit_code':r.returncode,'stderr_bytes':len(r.stderr),'stdout_sha256':sha(r.stdout),'historical_receipt_git_blob':entries[HISTORICAL]['git_blob_sha1'],'historical_receipt_sha256':sha(old),'actual_receipt_sha256':sha(now),'exact_historical_receipt_match':True,'prebuild_drift_refusals':controls,'actual_objects':actual['exact_objects'],'actual_exports':actual['exact_exports'],'actual_direct_relocations':actual['actual_direct_relocations'],'actual_linked_buffer_calls':actual['actual_linked_buffer_calls'],'forward_link_sha256':actual['forward_link_sha256'],'reverse_link_sha256':actual['reverse_link_sha256'],'transcript_sha256':actual['transcript_sha256'],'verified_objects':lock['entries'],'v9_union_replay':False,'live_block_devices_accessed':0,'production_integration':False}
    (out/'receipt.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(json.dumps({k:v for k,v in result.items() if k!='verified_objects'},sort_keys=True))
if __name__=='__main__':main()
