#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original anonymous ceil-log2 numeric function, fixed direct stages, strict-first graph."""
import argparse,hashlib,json,subprocess,tempfile,sys,struct
from pathlib import Path
import linux_count_order_values_v1_compare as compare
import linux_priority_arrays_stack_v1 as stack
R=Path(__file__).resolve().parents[1]
FIX=R/'tests/fixtures/linux_count_order_values_v1'
LOCK=R/'compatibility/native-linux-count-order-values-v1-source-lock.json'
BASE=R/'docs/evidence/native-linux-count-order-values-v1.json'
OLD=('linux_count_order_values_v1','949bc761245f3897f84d70d585d944f374a00b2618f648770d9ba7c5edb48f3b','fd3ddd29b8099c81f8c338a5ea310ecde0c3f1012831e86fce5cf5edc646b998')
NEW=('linux_count_order_fixed_stages_v2','8bea150a22a40daad4fb9222ca9478a408600e1c0ad64a88a0b3d45ccdaf0363','e0f914b1b7ea28b4e42548021e5e1d9afd8b2cce9da8c630cbabd5fc083cb523')
ELIDED=('linux_count_order_dead_select_v3','df43badeb8998f12c94069ceacc99e148c589d3f52da308e61793a9685c68223','b2db8b0f72959004bc74e7c2c7383699d467054c6bd37ebc0fa79c16893256da')
SEEDED=('linux_count_order_zero_seed_v4','1441cefe9866fa68224b7abcfa45d8d466de288d980c223b05b3bed3bbf91668',None)
PROVIDER=('linux_bit_scan_v1','e55ab86134ef2a4920b8971d710e1e95e281ee3534526acc897f310d4f0cf844','940d6703e47bf1a153a46b732b32a9002f530f560d08519e19332606368b176a')
COMP='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
DECODE='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
NAMES=set(compare.NAMES)|{'native_linux_fls32_v1','native_linux_fls64_v1','native_linux_ffs32_v1','native_linux_fls64_nonzero_v1','native_linux_ffs64_nonzero_v1'}
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def run(*a,**kw):return subprocess.run([str(x) for x in a],capture_output=True,check=True,**kw).stdout
def source(p):
    n,s,o=p;b=(R/'src'/(n+'.hepta')).read_bytes();assert sha(b)==s;return b
def proof():
    count=0
    for mode,v in compare.cases():
        width=(32,64)[mode];x=v&((1<<width)-1)
        if not x:assert compare.model(mode,v)==(1<<64)-1;continue
        prev=x-1
        if not prev:assert compare.model(mode,v)==0;continue
        idx=1;word=prev
        for k in ((16,8,4,2,1) if width==32 else (32,16,8,4,2,1)):
            assert 0<word<1<<(2*k)
            up=word>>k
            if up:word=up;idx+=k
            assert 0<word<1<<k and idx+word.bit_length()-1==prev.bit_length()
            count+=1
        assert word==1 and idx==compare.model(mode,v)
    return count
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--compiler',type=Path,required=True);ap.add_argument('--upstream-dir',type=Path,required=True);ap.add_argument('--qemu-i386',type=Path,required=True);ap.add_argument('--report',type=Path,required=True);a=ap.parse_args();c=a.compiler.resolve();qemu=a.qemu_i386.resolve()
    assert sha(c.read_bytes())==COMP and sha((R/'tests/linux_priority_arrays_stack_v1.py').read_bytes())==DECODE
    raw=BASE.read_bytes();assert sha(raw)=='c54a0aa9c94a031bb3ad72c40cbbbdb1ad49af4b67b3b4848b9f5dbe1fc458d7';prior=json.loads(raw)
    lockraw=LOCK.read_bytes();assert sha(lockraw)==prior['source_lock']['sha256'];lock=json.loads(lockraw);prior_lock=(R/lock['prior_source_lock']['path']).read_bytes();assert len(prior_lock)==lock['prior_source_lock']['bytes'] and sha(prior_lock)==lock['prior_source_lock']['sha256']
    for u in json.loads(prior_lock)['files']:
        b=(R/u['local_path']).read_bytes();assert len(b)==u['bytes'] and sha(b)==u['sha256'] and blob(b)==u['git_blob']
    b=(a.upstream_dir/'bitops.h').read_bytes();r=lock['original_bitops'];assert len(b)==r['bytes'] and sha(b)==r['sha256'] and blob(b)==r['git_blob']
    e=(FIX/'order.inc').read_bytes();assert len(e)==lock['original_extra_excerpt']['bytes'] and sha(e)==lock['original_extra_excerpt']['sha256'] and e in b
    assert sha(qemu.read_bytes())==lock['i386_qemu_sha256']
    old,new,provider,elided,seeded=map(source,(OLD,NEW,PROVIDER,ELIDED,SEEDED));assert blob(provider)==lock['existing_provider']['git_blob']
    run(sys.executable,R/'tools/author_linux_count_order_fixed_stages_v2.py','--check');checks=proof()
    d=new
    for name,line,var in [('native_linux_count_order32_value_v1',b'  w5:u64 = select(take4,u4,w4)\n',b'w5'),('native_linux_count_order64_value_v1',b'  w6:u64 = select(take5,u5,w5)\n',b'w6')]:
        i=d.index(b'fn '+name.encode()+b'(');j=d.index(b'\nend\n',i)+5;region=d[i:j];assert region.count(var)==1 and region.count(line)==1;d=d[:i]+region.replace(line,b'')+d[j:]
    assert d==elided
    before=b'''  live:bool = compare.ne(prev,rz)
  branch live stages(prev) result_zero()
block result_zero()
  zz:u64 = const() {"value":0}
  ret(zz)
block stages(w0:u64)
  z0:u64 = const() {"value":0}
  idx0:u64 = const() {"value":1}
'''
    after=b'''  live:bool = compare.ne(prev,rz)
  seed:u64 = select(live,one,rz)
  jump stages(prev,seed)
block stages(w0:u64,idx0:u64)
  z0:u64 = const() {"value":0}
'''
    assert elided.count(before)==2 and elided.replace(before,after)==seeded
    seedchecks=0
    for mode,v in compare.cases():
        w=(32,64)[mode];x=v&((1<<w)-1)
        if not x:continue
        prev=x-1;idx=int(prev!=0);word=prev
        for k in ((16,8,4,2,1) if w==32 else (32,16,8,4,2,1)):
            up=word>>k
            if up:word=up;idx+=k
            assert idx+(word.bit_length()-1 if word else 0)==prev.bit_length()
            seedchecks+=1
        assert idx==compare.model(mode,v)

    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);stack.NAMES=NAMES
        def comp(tag,src,pin=None):
            b=run(c,input=src,env={'PATH':''});assert b==run(c,input=src,env={'PATH':''}) and (not pin or sha(b)==pin)
            obj=d/(tag+'.o');obj.write_bytes(b);ab=d/(tag+'.abi');run('objcopy','--dump-section','.hia.abi='+str(ab),obj,d/(tag+'-copy.o'));assert obj.read_bytes()==b
            return obj,b,ab.read_bytes()
        p=comp('provider',provider,PROVIDER[2]);o=comp('old',old,OLD[2]);n=comp('new',new,NEW[2]);e=comp('elided',elided,ELIDED[2]);fseed=comp('seeded',seeded,SEEDED[2]);assert n[2]==e[2]==fseed[2]
        assert struct.unpack_from('<QQQ',o[2],8)==(1,4,320) and struct.unpack_from('<QQQ',n[2],8)==(1,2,320)
        assert o[2][:16]==n[2][:16] and o[2][24:32]==n[2][24:32] and o[2][32:672]==n[2][32:]
        assert run('readelf','-Wr',o[0]).count(b'R_X86_64_PLT32')==2 and b'There are no relocations' in run('readelf','-Wr',n[0]) and b'There are no relocations' in run('readelf','-Wr',e[0]) and b'There are no relocations' in run('readelf','-Wr',fseed[0])
        def link(tag,objs):
            so=d/(tag+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',*objs,'-o',so)
            assert b'There are no relocations' in run('readelf','-Wr',so) and not run('nm','-u',so).strip()
            st=stack.analyze(so,7);assert st['engineering_pass']==7
            return so,st
        graphs={}
        for tag,v in [('old',o),('new',n),('elided',e),('seeded',fseed)]:
            for order,objs in [('forward',[p[0],v[0]]),('reverse',[v[0],p[0]])]:graphs[tag+'_'+order]=link(tag+'_'+order,objs)
        # Entire original-sized two-object graphs pass before any actual call.
        for order in ('forward','reverse'):
            for key,v in graphs['old_'+order][1]['entries'].items():
                if key not in compare.NAMES:assert v['native_SP_excursion_bound']==graphs['new_'+order][1]['entries'][key]['native_SP_excursion_bound']==graphs['elided_'+order][1]['entries'][key]['native_SP_excursion_bound']==graphs['seeded_'+order][1]['entries'][key]['native_SP_excursion_bound']
        for tag,objs in [('old-missing',[o[0]]),('duplicate',[p[0],p[0],n[0]]),('duplicate-elided',[p[0],p[0],e[0]]),('duplicate-seeded',[p[0],p[0],fseed[0]])]:
            z=subprocess.run(['ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',*map(str,objs),'-o',str(d/(tag+'.so'))],capture_output=True);assert z.returncode!=0
        original=d/'lp64.so';run('gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-fsanitize=undefined','-fno-sanitize-recover=undefined','-I',FIX,'-I',R,FIX/'oracle.c','-o',original)
        exe=d/'guard';run('gcc','-O2','-std=gnu11','-Wall','-Wextra','-Werror','-pthread',R/'tests/linux_count_order_values_v1_stack.c','-o',exe,'-ldl')
        replay={}
        for tag,(so,st) in graphs.items():
            rows=d/'rows.inc';output=d/(tag+'.json');corpus=d/(tag+'.bin')
            run(sys.executable,'-I','-S','-B',Path(compare.__file__),'--native',so,'--original',original,'--rows',rows,'--output',output,'--corpus',corpus)
            got=json.loads(output.read_bytes());assert got==prior['comparison']
            assert sha(rows.read_bytes())==prior['i386_rows_source']['sha256']
            actual=json.loads(run('sh','-c','ulimit -c 0; exec "$@"','guard',exe,so,corpus));assert actual==prior['actual_protected_thread']
            replay[tag]=dict(static_stack=st,comparison=got,actual_guard=actual,linked_sha256=sha(so.read_bytes()))
        i386={}
        for name,opt,bad in [('o0','-O0',False),('o2','-O2',False),('wrong','-O2',True)]:
            elfpath=d/(name+'.elf');flags=['-m32','-DTARGET32','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start',opt,'-Wall','-Wextra','-Werror']+(['-DWRONG_EXPECT'] if bad else [])
            run('gcc',*flags,'-I',d,'-I',FIX,'-I',R,FIX/'oracle.c','-o',elfpath);hdr=run('readelf','-Wh',elfpath);assert b'ELF32' in hdr and b'Intel 80386' in hdr
            z=subprocess.run([str(qemu),str(elfpath)],capture_output=True,timeout=30);assert z.returncode==(1 if bad else 0) and not z.stdout and not z.stderr
            i386[name]=dict(exit=z.returncode,elf_sha256=sha(elfpath.read_bytes()),actual_C_calls=0 if bad else prior['comparison']['actual_original_i386_calls_per_successful_build'])
        good=compare.native(graphs['new_forward'][0]);eg=compare.native(graphs['elided_forward'][0]);sg=compare.native(graphs['seeded_forward'][0]);cs=compare.bind(original,['original32','original_long']);muts={}
        def detect(tag,caller,provider):
            so,st=link(tag+'-link',[provider[0],caller[0]]);f=compare.native(so)
            for m,v in compare.cases():
                want=compare.model(m,v);got=f[m](v)
                if got!=want:
                    assert good[m](v)==eg[m](v)==sg[m](v)==cs[m](v)==want
                    muts[tag]=dict(mode=m,value=v,expected=want,observed=got,strict_pass=st['engineering_pass']);return
            raise AssertionError(tag)
        for tag,mode,a0,b0 in [('wrong32-zero',0,b'minus_one:u64 = const() {"value":18446744073709551615}',b'minus_one:u64 = const() {"value":0}'),('wrong32-narrow',0,b'{"value":4294967295}',b'{"value":18446744073709551615}'),('wrong64-decrement',1,b'int.sub.wrap(x,one)',b'int.add.wrap(x,one)'),('wrong-stage',0,b'delta4:u64 = select(take4,k4,z0)',b'delta4:u64 = select(take4,z0,z0)')]:
            i=new.index(b'fn '+compare.NAMES[mode].encode()+b'(');j=new.index(b'\nend\n',i)+5;s=new[i:j];assert s.count(a0)==1
            detect(tag,comp(tag,new[:i]+s.replace(a0,b0)+new[j:]),p)
        for tag,mode,a0,b0 in [('wrong32-zero',0,b'minus_one:u64 = const() {"value":18446744073709551615}',b'minus_one:u64 = const() {"value":0}'),('wrong32-narrow',0,b'{"value":4294967295}',b'{"value":18446744073709551615}'),('wrong64-decrement',1,b'int.sub.wrap(x,one)',b'int.add.wrap(x,one)'),('wrong-stage',0,b'delta4:u64 = select(take4,k4,z0)',b'delta4:u64 = select(take4,z0,z0)')]:
            i=elided.index(b'fn '+compare.NAMES[mode].encode()+b'(');j=elided.index(b'\nend\n',i)+5;body=elided[i:j];assert body.count(a0)==1
            detect('elided-'+tag,comp('elided-'+tag,elided[:i]+body.replace(a0,b0)+elided[j:]),p)
            assert muts[tag]==muts['elided-'+tag]
        for tag,mode,a0,b0 in [('wrong32-zero',0,b'minus_one:u64 = const() {"value":18446744073709551615}',b'minus_one:u64 = const() {"value":0}'),('wrong32-narrow',0,b'{"value":4294967295}',b'{"value":18446744073709551615}'),('wrong64-decrement',1,b'int.sub.wrap(x,one)',b'int.add.wrap(x,one)'),('wrong-stage',0,b'delta4:u64 = select(take4,k4,z0)',b'delta4:u64 = select(take4,z0,z0)'),('wrong32-seed',0,b'select(live,one,rz)',b'select(live,one,one)'),('wrong64-seed',1,b'select(live,one,rz)',b'select(live,rz,rz)')]:
            i=seeded.index(b'fn '+compare.NAMES[mode].encode()+b'(');j=seeded.index(b'\nend\n',i)+5;body=seeded[i:j];assert body.count(a0)==1
            detect('seeded-'+tag,comp('seeded-'+tag,seeded[:i]+body.replace(a0,b0)+seeded[j:]),p)
            if not tag.endswith('seed'):assert muts[tag]==muts['seeded-'+tag]
        a0=b'absent_result:u64 = const() {"value":0}';b0=b'absent_result:u64 = const() {"value":1}';i=provider.index(b'fn native_linux_fls32_v1(');j=provider.index(b'\nend\n',i)+5;s=provider[i:j];assert s.count(a0)==1
        badp=comp('wrong-fls-provider',provider[:i]+s.replace(a0,b0)+provider[j:]);detect('historical-wrong-provider-with-old-caller',o,badp)
        so,st=link('wrong-provider-new-caller',[badp[0],n[0]]);f=compare.native(so);assert all(f[m](v)==compare.model(m,v) for m,v in compare.cases())
        so,st=link('wrong-provider-elided-caller',[badp[0],e[0]]);f=compare.native(so);assert all(f[m](v)==compare.model(m,v) for m,v in compare.cases())
        so,st=link('wrong-provider-seeded-caller',[badp[0],fseed[0]]);f=compare.native(so);assert all(f[m](v)==compare.model(m,v) for m,v in compare.cases())
        out=dict(status='PASS_ORDINARY_COUNT_ORDER_ZERO_SEED',compiler_sha256=COMP,decoder_sha256=DECODE,qemu_i386_sha256=sha(qemu.read_bytes()),old=OLD,new=NEW,elided=ELIDED,elided_object_sha256=sha(e[1]),seeded=SEEDED,seeded_object_sha256=sha(fseed[1]),unchanged_provider=PROVIDER,original_report_sha256=sha(raw),source_lock_sha256=sha(lockraw),export_records_sha256=sha(n[2][32:]),old_import_records=2,new_import_records=0,old_actual_relocations=2,new_actual_relocations=0,mathematical_stage_invariants=checks,zero_seed_stage_invariants=seedchecks,actual_missing_old_and_duplicate_refusals=4,replay=replay,actual_i386_C=i386,actual_compiled_controls=muts,actual_wrong_provider_new_independence_rows=prior['comparison']['actual_native_calls'],actual_wrong_provider_elided_independence_rows=prior['comparison']['actual_native_calls'],actual_wrong_provider_seeded_independence_rows=prior['comparison']['actual_native_calls'],scope='Only exact original anonymous integer ceil-log2 count; original full two-object graph retained including all five unchanged provider exports though candidate caller no longer imports them. Old missing-provider and wrong-provider controls remain separately exercised. No actual resource/device, bitmap, system, data export or kernel. Prior typed admission controls pinned but not claimed newly run. i386 is only original C in fixed prior emulator, not new HIA target.',full_linux='HOLD')
        a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print(json.dumps(dict(status=out['status'],original_rows=prior['comparison']['actual_native_calls'],proof=checks,mutants=len(muts))))
if __name__=='__main__':main()
