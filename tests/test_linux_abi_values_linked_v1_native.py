#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Re-execute the seven existing exact original-reference suites through one native provider."""
import argparse,contextlib,ctypes as C,hashlib as H,importlib,io,json,pathlib as P,subprocess as S,sys
ROOT=P.Path(__file__).resolve().parents[1]
LOCK=ROOT/'compatibility/linux-abi-values-linked-v1-source-lock.json'
def ident(b):return {'bytes':len(b),'sha256':H.sha256(b).hexdigest(),'git_blob_sha1':H.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def run(cmd,**kw):return S.run([str(x) for x in cmd],check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def need(condition,msg):
    if not condition:raise ValueError(msg)
def tool(path,want):
    need(H.sha256(path.read_bytes()).hexdigest()==want,'wrong tool identity')
def repo_verify(root,lock):
    for path,want in lock['repository_source_identities'].items():
        need(ident((root/path).read_bytes())==want,'wrong repository source: '+path)
def original_verify(root,lock):
    union={}
    for path in lock['repository_source_identities']:
      if not path.endswith('source-lock.json'):continue
      rec=json.loads((ROOT/path).read_text())
      need(rec['linux_commit']==lock['linux_commit'],'wrong original pin')
      for p,expected in rec['source'].items():
        if p in union:need(union[p]==expected,'conflicting original identity: '+p)
        union[p]=expected
    for p,want in union.items():need(ident((root/p).read_bytes())==want,'wrong original source: '+p)
    return union
def compile_obj(compiler,source,obj):
    obj.write_bytes(run([compiler],input=source,env={'PATH':''}))
    hdr=run(['readelf','-Wh',obj]).decode()
    need('REL (Relocatable file)' in hdr and 'Advanced Micro Devices X86-64' in hdr,'wrong native object target')
    need(not run(['nm','-u',obj]).strip(),'undefined native symbols')
def link(objects,out):
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',out,*objects])
    need('(NEEDED)' not in run(['readelf','-Wd',out]).decode(),'unexpected provider dependencies')
def check_roster(path,names):
    lines=run(['nm','-D','--defined-only',path]).decode().splitlines()
    observed=sorted(line.split()[-1] for line in lines if line.strip())
    need(observed==names,'wrong provider export roster')
def provider(build,compiler,lock):
    build.mkdir(parents=True,exist_ok=True);objects={}
    for u in lock['units']:
      src=(ROOT/u['source']).read_bytes();obj=build/(u['name']+'.o')
      compile_obj(compiler,src,obj);need(ident(obj.read_bytes())==u['object_identity'],'wrong object identity: '+u['name']);objects[u['name']]=obj
    out=build/'provider.so';link(list(objects.values()),out);check_roster(out,lock['expected_exports'])
    lib=C.CDLL(str(out));fs={}
    for name in lock['expected_exports']:
      f=getattr(lib,name);f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;fs[name]=f
    return {'objects':objects,'file':out,'functions':fs,'library':lib}
def same_provider(a,b):
    need(a['file'].read_bytes()==b['file'].read_bytes(),'provider cold byte mismatch')
    for name in a['objects']:need(a['objects'][name].read_bytes()==b['objects'][name].read_bytes(),'cold object mismatch: '+name)
def replay_unit(u,providers,compiler,qemu,linux,build):
    # Import exact original suite, then substitute only its positive native
    # provider loader. Its whole original C/ELF32 reference, models, corpus,
    # guards and negative-mutant compilation run unchanged. No monkeypatch
    # alters arithmetic, expected rows, fixture choice or source validation.
    module=importlib.import_module(P.Path(u['test']).stem)
    patch=u['patch'];original=getattr(module,patch)
    used=[];src=(ROOT/u['source']).read_bytes()
    do_build=build/u['name'];do_build.mkdir(parents=True,exist_ok=True)
    def single(b,c,s,label):
        if label not in ('native_a','native_b'):return original(b,c,s,label)
        need(s==src and P.Path(c)==compiler,'wrong replay source/tool')
        idx=0 if label.endswith('_a') else 1;p=providers[idx];used.append(label)
        funcs=[p['functions'][n] for n in u['exports']]
        return (funcs[0] if len(funcs)==1 else funcs),p['objects'][u['name']]
    def pair(b,c,source,other,label):
        if label not in ('cold_a','cold_b'):return original(b,c,source,other,label)
        need(source==src and P.Path(c)==compiler,'wrong paired replay source/tool')
        idx=0 if label.endswith('_a') else 1;p=providers[idx];used.append(label)
        other_name='linux_compat_sysinfo_v1' if u['name']=='linux_sysinfo_stages_v1' else 'linux_x32_number_v1'
        need(other==(ROOT/'src'/(other_name+'.hepta')).read_bytes(),'wrong paired dependency source')
        # Native module's original function order is recorded by source export
        # order; dependencies were linked physically into the same provider.
        extra='native_linux_compat_sysinfo_v1' if other_name=='linux_compat_sysinfo_v1' else 'native_linux_x32_number_v1'
        funcs=[p['functions'][n] for n in u['exports']+[extra]]
        return funcs,[p['objects'][u['name']],p['objects'][other_name]],p['file']
    setattr(module,patch,single if patch=='native' else pair)
    last=sys.argv;sys.argv=[u['test'],'--linux-root',str(linux),'--compiler',str(compiler),'--build',str(do_build)]
    if u['qemu']:sys.argv+=['--qemu-i386',str(qemu)]
    try:
      with contextlib.redirect_stdout(io.StringIO()):module.main()
    finally:sys.argv=last;setattr(module,patch,original)
    need(used==(['native_a','native_b'] if patch=='native' else ['cold_a','cold_b']),'original suite did not consume both linked providers: '+u['name'])
    observed=json.loads((do_build/'receipt.json').read_text());prior=json.loads((ROOT/u['receipt']).read_text())
    need(observed[u['transcript_key']]==u['transcript_sha256']==prior[u['transcript_key']],'linked original transcript mismatch: '+u['name'])
    # The two pair suites record their linked ELF: expected to differ from the
    # old pair-only ELF; every other actual receipt field must be identical.
    if patch=='build_link':
        need(observed['linked_shared_object']==ident(providers[0]['file'].read_bytes()),'not actual joint provider')
        need(observed['linked_shared_object']!=prior['linked_shared_object'],'pair-only provider was reused')
        observed_cmp=dict(observed);prior_cmp=dict(prior)
        observed_cmp.pop('linked_shared_object');prior_cmp.pop('linked_shared_object')
    else:observed_cmp=observed;prior_cmp=prior
    need(observed_cmp==prior_cmp,'original suite other receipt fields differ: '+u['name'])
    return {'transcript':observed[u['transcript_key']],'receipt':ident((do_build/'receipt.json').read_bytes()),'used_linked_provider_labels':used,'other_receipt_fields_exact':True}
def expect_refusal(f,reason):
    try:f()
    except ValueError as e:need(reason in str(e),'wrong refusal: '+str(e));return str(e)
    raise AssertionError('negative accepted: '+reason)
def main():
    p=argparse.ArgumentParser();p.add_argument('--linux-root',type=P.Path,required=True);p.add_argument('--compiler',type=P.Path,required=True);p.add_argument('--qemu-i386',type=P.Path,required=True);p.add_argument('--build',type=P.Path,required=True);a=p.parse_args()
    linux=a.linux_root.resolve();compiler=a.compiler.resolve();qemu=a.qemu_i386.resolve();build=a.build.resolve();build.mkdir(parents=True,exist_ok=True)
    lock=json.loads(LOCK.read_text());repo_verify(ROOT,lock);union=original_verify(linux,lock);tool(compiler,lock['compiler_sha256']);tool(qemu,lock['qemu_sha256'])
    providers=[provider(build/label,compiler,lock) for label in ('cold_a','cold_b')];same_provider(*providers)
    for s in (ROOT/'tests',ROOT/'tools'):sys.path.insert(0,str(s))
    results={u['name']:replay_unit(u,providers,compiler,qemu,linux,build/'replayed') for u in lock['units']}
    neg={}
    neg['wrong_compiler']=expect_refusal(lambda:tool(qemu,lock['compiler_sha256']),'wrong tool identity')
    neg['wrong_qemu']=expect_refusal(lambda:tool(compiler,lock['qemu_sha256']),'wrong tool identity')
    wrong_src=build/'wrong_source';wrong_src.mkdir(exist_ok=True)
    for path,want in lock['repository_source_identities'].items():
      dest=wrong_src/path;dest.parent.mkdir(parents=True,exist_ok=True)
      dest.write_bytes((ROOT/path).read_bytes()+(b'\n' if path=='src/linux_x32_number_v1.hepta' else b''))
    neg['wrong_repository_source']=expect_refusal(lambda:repo_verify(wrong_src,lock),'wrong repository source: src/linux_x32_number_v1.hepta')
    wrong_linux=build/'wrong_linux';wrong_linux.mkdir(exist_ok=True)
    for path in union:
      dest=wrong_linux/path;dest.parent.mkdir(parents=True,exist_ok=True)
      dest.write_bytes((linux/path).read_bytes()+(b'\n' if path=='kernel/time/time.c' else b''))
    neg['wrong_original_source']=expect_refusal(lambda:original_verify(wrong_linux,lock),'wrong original source: kernel/time/time.c')
    objs=providers[0]['objects'];missing=build/'missing_object.so'
    link([v for k,v in objs.items() if k!='linux_statfs_values_v1'],missing)
    neg['missing_object']=expect_refusal(lambda:check_roster(missing,lock['expected_exports']),'wrong provider export roster')
    # Compilable same-symbol wrong provider: name roster alone is insufficient.
    x32=(ROOT/'src/linux_x32_number_v1.hepta').read_bytes();bad=x32.replace(b'{"value":548}',b'{"value":547}')
    need(bad!=x32,'mutation absent')
    mutant=build/'wrong_x32.o';compile_obj(compiler,bad,mutant)
    wrongobj=build/'wrong_object.so';link([mutant if k=='linux_x32_number_v1' else v for k,v in objs.items()],wrongobj)
    check_roster(wrongobj,lock['expected_exports'])
    need(ident(mutant.read_bytes())!=next(u['object_identity'] for u in lock['units'] if u['name']=='linux_x32_number_v1'),'wrong object indistinguishable')
    neg['same_roster_wrong_provider']=expect_refusal(lambda:need(ident(wrongobj.read_bytes())==ident(providers[0]['file'].read_bytes()),'wrong provider byte identity'),'wrong provider byte identity')
    from test_linux_x32_number_v1_native import call as call_x32
    f=C.CDLL(str(wrongobj)).native_linux_x32_number_v1;f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    correct=providers[0]['functions']['native_linux_x32_number_v1']
    need(call_x32(f,0x40000000+547,1)!=call_x32(correct,0x40000000+547,1),'same-roster mutant not behaviorally distinct')
    lock_identity=ident(LOCK.read_bytes())
    receipt={'source_branch_head':lock['source_branch_head'],'linux_commit':lock['linux_commit'],'source_lock':lock_identity,'original_files':len(union),'repository_source_files':len(lock['repository_source_identities']),'compiler_sha256':lock['compiler_sha256'],'qemu_sha256':lock['qemu_sha256'],'provider':ident(providers[0]['file'].read_bytes()),'objects':{k:ident(v.read_bytes()) for k,v in objs.items()},'exports':lock['expected_exports'],'cold_links':2,'replayed_units':results,'negative_controls':neg,'same_roster_mutant_behavior_differs':True,'default_dispatch_changed':False,'actual_api_syscalls_executed':False,'status':'PASS'}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
