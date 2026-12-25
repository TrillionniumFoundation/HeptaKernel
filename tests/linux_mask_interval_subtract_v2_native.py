#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Strict-first original anonymous interval, two-word interval and composition complete graphs."""
import argparse,hashlib,json,subprocess,sys,tempfile
from pathlib import Path
import linux_mask_interval_values_v1_compare as cmp
import linux_mask_interval_ilp32_values_v1_compare as ilp
import linux_mask_interval128_values_v1_compare as big
import linux_mask_shape_composed_values_v1_compare as comp
import linux_priority_arrays_stack_v1 as stack
R=Path(__file__).resolve().parents[1]
C='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07';DEC='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';Q='3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443'
PINS={
'old':('linux_mask_interval_values_v1','cbef00de8f1c62ad463be5636c8123d34a9deaa3b35235956f55eb628a909ac5','0cd68a525c64c6a553c12a6b14b52663a34b319fd5be8ae86204503ffdf98e34'),
'new':('linux_mask_interval_subtract_v2','74cbda7f747d0504108d54066d23aed1b18e433f6b41e46b7d3649eb7f9b4271','4b2d70cb0cd53ab78cb9c988ad7fff02b55e4854ec0430bcbd3b8e576f1254a4'),
'big':('linux_mask_interval128_values_v1','b171e86b885accb02f43744e751750c59aea465e65770348d74b7f49b46a7f7d','10db89c02ca88c1c67ba39e515406f506e2e08212601d0a3e3a58dd950f0cefa'),
'comp':('linux_mask_shape_composed_values_v1','260683b4b2731fd7135ec02f74a71ef83478692cc128a00d9883f65610496508','c4d8ad6252cf1e32b3fdb8ae5d8597cb4433fcde34e422edd8f82a1cfb6d2ba1'),
'shape':('linux_field_shape_values_v1','3aff3bae6f90b93965ff00b96b87d6b9606288cacc6f00f9e1216b7623acbc92','a3f1f634cb168feace2e1ba74308be20af0a8d2b01e2f408dc7af16c40188494'),
'division':('linux_math64_div_scalar_v1','7f2ba0104328b17855498fd3269511ae67b35d51847e4df9b2734cfdb6e14103','2e6fe779abe46e7f1ed75a39836d189fed4ee7de44ea4aed8d5432ab20a9c52f')}
STEMS={'base':'linux_mask_interval_values_v1','ilp':'linux_mask_interval_ilp32_values_v1','big':'linux_mask_interval128_values_v1','comp':'linux_mask_shape_composed_values_v1'}
RECEIPTS={'base':'cc0cc4663a3af701053f284389aca174e4fa551e5403ef5e5b7122ef9c44c016','ilp':'65c9c8ccaa3bfef3c1ebba1a3141caf992d95d1ae380b0badce3a31da5b32b2c','big':'284ffc923f5aaef744ce957380a06addf63f5abb5fb92b4c752b8c402318d8da','comp':'5763aa2d71c0960a6448e80ae8691cf6f71e231b52d9f13ca9ac49355dea76e2'}
def sha(b):return hashlib.sha256(b).hexdigest()
def git(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def run(*a,**kw):return subprocess.run(list(map(str,a)),check=True,capture_output=True,timeout=180,**kw).stdout
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--qemu-i386',type=Path,required=True);p.add_argument('--upstream-dir',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();c=a.compiler.resolve();q=a.qemu_i386.resolve();assert sha(c.read_bytes())==C and sha(q.read_bytes())==Q and sha((R/'tests/linux_priority_arrays_stack_v1.py').read_bytes())==DEC
    prior={};locks={};fix={}
    for k,stem in STEMS.items():
        fix[k]=R/'tests/fixtures'/stem;b=(R/'docs/evidence'/('native-'+stem.replace('_','-')+'.json')).read_bytes();assert sha(b)==RECEIPTS[k];prior[k]=json.loads(b)
        b=(R/'compatibility'/('native-'+stem.replace('_','-')+'-source-lock.json')).read_bytes();assert sha(b)==prior[k]['source_lock']['sha256'];locks[k]=json.loads(b)
    for k,lk in locks.items():
        if 'original_excerpts' in lk:
            for path,row in lk['original_excerpts'].items():b=(R/path).read_bytes();assert sha(b)==row['sha256'] and len(b)==row['bytes']
        if 'prior_source_locks' in lk:
            for path,row in lk['prior_source_locks'].items():
                b=(R/path).read_bytes();assert sha(b)==row['sha256'] and len(b)==row['bytes'];d=json.loads(b);up=[]
                for file,r in d['source_files'].items():
                    x=(a.upstream_dir/r.get('local_name',Path(file).name)).read_bytes();assert len(x)==r['bytes'] and sha(x)==r['sha256'] and git(x)==r['git_blob'];up.append(x)
                for name,r in d['exact_excerpts'].items():assert any(Path(p).name==name and sha((R/p).read_bytes())==r['sha256'] and any((R/p).read_bytes() in x for x in up) for p in lk['original_excerpts'])
    # Check the base original source even if a dependent lock already included it.
    up=[]
    for file,row in locks['base']['source_files'].items():
        b=(a.upstream_dir/row.get('local_name',Path(file).name)).read_bytes();assert len(b)==row['bytes'] and sha(b)==row['sha256'] and git(b)==row['git_blob'];up.append(b)
    for name,row in locks['base']['exact_excerpts'].items():
        b=(fix['base']/name).read_bytes();assert sha(b)==row['sha256'] and len(b)==row['bytes'] and any(b in x for x in up)
    sources={k:(R/'src'/(v[0]+'.hepta')).read_bytes() for k,v in PINS.items()};assert all(sha(b)==PINS[k][1] for k,b in sources.items());run(sys.executable,R/'tools/author_linux_mask_interval_subtract_v2.py','--check')
    assert sources['new'].split(b'block construct(')[0]==sources['old'].split(b'block construct(')[0] and sources['new'].split(b'block invalid()')[1]==sources['old'].split(b'block invalid()')[1]
    proof=0;mask=(1<<64)-1
    for w in cmp.W:
        for h in range(w):
            for l in range(h+1):assert (((2<<h)&mask)-(1<<l))&mask==cmp.model(w,h,l);proof+=1
    divnames={'native_linux_div64_u64_scalar_v1','native_linux_div64_u64_remainder_scalar_v1','native_linux_div_s64_scalar_v1','native_linux_div_s64_remainder_scalar_v1','native_linux_div64_s64_scalar_v1','native_linux_div64_s64_remainder_scalar_v1'}
    allnames={'base':{cmp.NAME},'big':{cmp.NAME,big.NAME},'comp':{cmp.NAME,comp.NAME,'native_linux_field_shape_value_v1'}|divnames}
    with tempfile.TemporaryDirectory() as t:
        d=Path(t)
        def obj(tag,raw,pin=None):
            b=run(c,input=raw,env={'PATH':''});assert b==run(c,input=raw,env={'PATH':''}) and (pin is None or sha(b)==pin);o=d/(tag+'.o');o.write_bytes(b);abi=d/(tag+'.abi');run('objcopy','--dump-section','.hia.abi='+str(abi),o,d/(tag+'-copy.o'));assert o.read_bytes()==b;return o,abi.read_bytes(),sha(b)
        ob={k:obj(k,v,PINS[k][2]) for k,v in sources.items()};assert ob['old'][1]==ob['new'][1]
        def graph(tag,objs,kind):
            so=d/(tag+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',*objs,'-o',so);assert b'There are no relocations' in run('readelf','-Wr',so) and not run('nm','-u',so).strip();stack.NAMES=allnames[kind];st=stack.analyze(so,len(stack.NAMES));assert st['engineering_pass']==len(stack.NAMES);return so,st
        def regular(k,kind):
            if kind=='base':return [ob[k][0]]
            if kind=='big':return [ob[k][0],ob['big'][0]]
            return [ob['division'][0],ob[k][0],ob['shape'][0],ob['comp'][0]]
        results={};parts={}
        for k in ('old','new'):
            for kind in ('base','big','comp'):
                ps=regular(k,kind);parts[k+'-'+kind+'F']=(kind,*graph(k+'-'+kind+'F',ps,kind))
                if kind!='base':parts[k+'-'+kind+'R']=(kind,*graph(k+'-'+kind+'R',ps[::-1],kind))
        # All ten old/new standalone and complete caller graphs pass before any execution.
        flags=['-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-fsanitize=undefined','-fno-sanitize-recover=undefined'];ref=d/'original-base.so';run('gcc',*flags,fix['base']/'oracle.c','-o',ref)
        br=[]
        for opt in ('-O0','-O2'):
            so=d/('original-big'+opt+'.so');run('gcc',*flags[:2],opt,*flags[3:],fix['big']/'oracle.c','-o',so);br.append(so)
        literal=d/'literal_cases.inc';lines=['uint64_t original(uint64_t mode, uint64_t index){switch(index){']
        for idx,(w,h,l) in enumerate(comp.intervals()):
            expr=f'GENMASK_U{w}({h},{l})';lines.append(f'case {idx}:if(mode==0)return {expr};if(mode==1)return field_multiplier({expr});if(mode==2)return field_max({expr});break;')
        lines+=['}abort();}'];literal.write_text('\n'.join(lines)+'\n');cr=d/'original-comp.so';run('gcc',*flags,'-I',d,fix['comp']/'oracle.c','-o',cr)
        guard={}
        for kind in ('base','big','comp'):
            exe=d/(kind+'-guard');run('gcc','-O2','-std=gnu11','-Wall','-Wextra','-Werror','-pthread',R/'tests'/(STEMS[kind]+'_stack.c'),'-o',exe,'-ldl');guard[kind]=exe
        def target(k,kind,so,st,report_tag):
            m={'base':cmp,'big':big,'comp':comp,'ilp':ilp}[kind];out=d/(report_tag+'.json');corpus=d/(report_tag+'.bin');args=[]
            if kind=='base':args=['--original',ref]
            elif kind=='big':args=['--original-o0',br[0],'--original-o2',br[1]]
            elif kind=='comp':args=['--original',cr]
            else:args=['--rows',d/(report_tag+'-rows.inc')]
            run(sys.executable,'-I','-S','-B',Path(m.__file__),'--native',so,*args,'--output',out,'--corpus',corpus);res=json.loads(out.read_bytes());assert res==prior[kind]['comparison'];g=json.loads(run('sh','-c','ulimit -c 0; exec "$@"','guard',guard['base' if kind=='ilp' else kind],so,corpus));assert g==prior[kind]['actual_protected_thread'];results[report_tag]=dict(static_stack=st,comparison=res,guard=g)
        for tag,(kind,so,st) in parts.items():target(tag,kind,so,st,tag)
        for k in ('old','new'):
            _,so,st=parts[k+'-baseF'];target(k,'ilp',so,st,k+'-ilp')
        assert (d/'old-ilp-rows.inc').read_bytes()==(d/'new-ilp-rows.inc').read_bytes();(d/'rows.inc').write_bytes((d/'old-ilp-rows.inc').read_bytes());ic={}
        for name,opt,bad in [('o0','-O0',False),('o2','-O2',False),('wrong','-O2',True)]:
            exe=d/(name+'.elf');opts=['-m32','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start',opt,'-Wall','-Wextra','-Werror']+(['-DWRONG_EXPECT'] if bad else []);run('gcc',*opts,'-I',d,fix['ilp']/'oracle.c','-o',exe);hdr=run('readelf','-Wh',exe);assert b'ELF32' in hdr and b'Intel 80386' in hdr;z=subprocess.run([str(q),str(exe)],capture_output=True,timeout=30);assert z.returncode==(1 if bad else 0) and not z.stdout and not z.stderr;ic[name]=dict(elf_sha256=sha(exe.read_bytes()),exit=z.returncode,original_calls=0 if bad else prior['ilp']['comparison']['actual_original_calls_per_successful_i386_build'])
        for kind in ('base','ilp','big','comp'):
            tags=[k for k in results if '-'+kind in k];assert len({(d/(k+'.bin')).read_bytes() for k in tags})==1
        ccontrols={}
        groups={'base':[('GENMASK_U32(1,2)',False),('GENMASK_U8(8,0)',False),('GENMASK_U64(64,0)',False),('BIT_U16(16)',False),('BIT_U32(-1)',False),('GENMASK_U8(7,0)',True),('GENMASK_U64(63,0)',True),('BIT_U64(63)',True)],'big':[('GENMASK_U128(3,4)',False),('GENMASK_U128(128,0)',False),('GENMASK_U128(127,-1)',False),('GENMASK_U128(127,0)',True),('GENMASK_U128(64,63)',True),('GENMASK_U128(127,127)',True)],'ilp':[('GENMASK(32,0)',False),('GENMASK_U64(64,0)',False),('BIT_U32(32)',False),('GENMASK_U32(1,2)',False),('GENMASK(31,0)',True),('GENMASK_ULL(63,0)',True)]}
        for kind,group in groups.items():
            ccontrols[kind]=[]
            for idx,(expr,good) in enumerate(group):
                o=d/(kind+'-control'+str(idx)+'.o');args=['gcc']+(['-m32','-ffreestanding'] if kind=='ilp' else [])+['-O2','-Wall','-Wextra','-Werror','-DCONTROL='+expr,'-c',str(fix[kind]/'oracle.c'),'-o',str(o)];z=subprocess.run(args,capture_output=True,timeout=10);assert (z.returncode==0)==good and o.exists()==good
                if not good:assert b'static assertion failed' in z.stderr or b'shift count' in z.stderr
                ccontrols[kind].append(dict(expression=expr,exit=z.returncode,expected_success=good))
        # Original source controls with corresponding arithmetic replacements, original typed/raw controls historical only.
        controls={};new=sources['new'];cs=cmp.oracle(ref)[0];cb=big.oracle(br[1]);cc=comp.oracle(cr);ids={row:i for i,row in enumerate(comp.intervals())}
        def detect(tag,kind,f,good,st,h):
            model={'base':cmp,'ilp':ilp,'big':big,'comp':comp}[kind]
            for row in model.cases():
                want=model.model(*row);got=f(*row)
                if got!=want:
                    assert good(*row)==want
                    if kind=='base' and want:assert cs(*row)==want
                    if kind=='big' and row[0]<2 and row[2]<=row[1]<128:assert cb(*row)==want
                    if kind=='comp' and want:assert cc(row[0],ids[row[1:]])==want
                    controls[tag]=dict(row=row,expected=want,observed=got,object_sha256=h,strict_pass=st['engineering_pass']);return
            raise AssertionError(tag)
        bm=[('wrong-width',b'{"value":8}',b'{"value":7}'),('wrong-high-bound',b'compare.lt(high,width)',b'compare.le(high,width)'),('wrong-low-order',b'compare.le(low,high)',b'compare.lt(low,high)'),('wrong-mask-op',b'int.sub.wrap(upper,lower)',b'int.add.wrap(upper,lower)'),('wrong-shift',b'int.shl.checked(one,l)',b'int.shr.checked(one,l)'),('wrong-tail',b'int.shl.checked(two,h)',b'int.shl.checked(two,l)')]
        for tag,aa,bb in bm:
            assert new.count(aa)==1;o,_,h=obj(tag,new.replace(aa,bb));so,st=graph(tag,[o],'base');detect(tag,'base',cmp.native(so),cmp.native(parts['new-baseF'][1]),st,h)
        for tag,aa,bb in [('wrong-width32',b'thirtytwo:u64 = const() {"value":32}',b'thirtytwo:u64 = const() {"value":64}'),('wrong-ilp-high-bound',b'compare.lt(high,width)',b'compare.le(high,width)')]:
            assert new.count(aa)==1;o,_,h=obj(tag,new.replace(aa,bb));so,st=graph(tag,[o],'base');detect(tag,'ilp',ilp.native(so),ilp.native(parts['new-baseF'][1]),st,h)
        bmut={'wrong-width128':(b'width:u64 = const() {"value":128}',b'width:u64 = const() {"value":127}'),'wrong-mode128':(b'compare.eq(m,zero)',b'compare.ne(m,zero)'),'wrong-cap':(b'cap:u64 = const() {"value":63}',b'cap:u64 = const() {"value":62}'),'wrong-floor':(b'floor:u64 = const() {"value":0}',b'floor:u64 = const() {"value":1}'),'wrong-adjust':(b'int.sub.wrap(bh,boundary)',b'int.sub.wrap(bh,bh)')}
        for tag,(aa,bb) in bmut.items():
            raw=sources['big'];assert raw.count(aa)==1;o,_,h=obj(tag,raw.replace(aa,bb));so,st=graph(tag,[ob['new'][0],o],'big');detect(tag,'big',big.native(so),big.native(parts['new-bigF'][1]),st,h)
        aa=b'int.sub.wrap(upper,lower)';bb=b'int.add.wrap(upper,lower)';o,_,h=obj('wrong-provider-big',new.replace(aa,bb));so,st=graph('wrong-provider-big',[o,ob['big'][0]],'big');detect('wrong-provider-big','big',big.native(so),big.native(parts['new-bigF'][1]),st,h)
        cm={'wrong-mode-comp':(b'bool.or(islow,ismax)',b'bool.and(islow,ismax)'),'wrong-endpoints':(b'call(w,h,l)',b'call(w,l,h)'),'wrong-shape-mode':(b'call(nm,nb)',b'call(nb,nm)')}
        for tag,(aa,bb) in cm.items():
            raw=sources['comp'];assert raw.count(aa)==1;o,_,h=obj(tag,raw.replace(aa,bb));so,st=graph(tag,[ob['division'][0],ob['new'][0],ob['shape'][0],o],'comp');detect(tag,'comp',comp.native(so),comp.native(parts['new-compF'][1]),st,h)
        aa=b'int.sub.wrap(upper,lower)';bb=b'int.add.wrap(upper,lower)';o,_,h=obj('wrong-provider-comp',new.replace(aa,bb));so,st=graph('wrong-provider-comp',[ob['division'][0],o,ob['shape'][0],ob['comp'][0]],'comp');detect('wrong-provider-comp','comp',comp.native(so),comp.native(parts['new-compF'][1]),st,h)
        aa=b'call(nf,nl)';bb=b'call(nl,nf)';raw=sources['shape'];assert raw.count(aa)==1;o,_,h=obj('wrong-shape-provider',raw.replace(aa,bb));so,st=graph('wrong-shape-provider',[ob['division'][0],ob['new'][0],o,ob['comp'][0]],'comp');detect('wrong-shape-provider','comp',comp.native(so),comp.native(parts['new-compF'][1]),st,h)
        out=dict(status='PASS_ORDINARY_MASK_INTERVAL_SUBTRACT',compiler_sha256=C,decoder_sha256=DEC,qemu_sha256=Q,pins=PINS,prior_receipts=RECEIPTS,exact_provider_abi_sha256=sha(ob['new'][1]),mathematical_defined_intervals=proof,results=results,actual_original_i386=ic,original_C_compile_controls=ccontrols,source_negative_controls=controls,full_linux='HOLD',scope='Anonymous supplied numeric intervals only. Standalone and original ILP32 and original two-word and four-object composition, all original checks retained; full complete graph static first, no actual bitmap/device/register/state/kernel, no new typed-admission or historical raw controls. Other callers unchanged. No production adoption.')
        a.report.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print(json.dumps(dict(status=out['status'],proof=proof,graphs=len(parts),controls=len(controls))))
if __name__=='__main__':main()
