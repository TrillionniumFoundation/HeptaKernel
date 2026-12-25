#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Strict-first replay of both anonymous integer sign extension entry points."""
import argparse, hashlib, json, subprocess, sys, tempfile
from pathlib import Path
import linux_sign_extend_values_v1_compare as cmp
import linux_priority_arrays_stack_v1 as stack
R=Path(__file__).resolve().parents[1]
FIX=R/'tests/fixtures/linux_sign_extend_values_v1'
BASE=R/'docs/evidence/native-linux-sign-extend-values-v1.json'
LOCK=R/'compatibility/native-linux-sign-extend-values-v1-source-lock.json'
C='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
DEC='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
PINS={'old':('linux_sign_extend_values_v1','7c0f1f77166ca779db764a05ba45920033a7d50ee6218fda7ecdeb5ddc6c7af9','eba75c7d5f38b5f6072aad86b089b19e66ce3d1c0bd0a65688b91a82d2ae0e67'),'v2':('linux_sign_extend_xor_v2','5e40a61b92b05c6220e7e1ae24f76d104a0f09ee1690d05a537594779b668ad9','76a118e70f7f6f2275c39aadce71e1b5ae5156cdba6637a0ba36c7fdf25853ec'),'new':('linux_sign_extend_low_minus_sign_v3','76a579e1d13471b97a9597043d1ece7ebd18966c0775cf8763d8baf7fda145b4',None)}
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*a,**kw):return subprocess.run(list(map(str,a)),capture_output=True,check=True,timeout=180,**kw).stdout
def proof():
    # For index i, h=2**i and the mask is 2*h-1 (including i=63).
    # x masked to [0,2*h) is either low (<h) or h+low; XOR h
    # yields h+low or low, respectively; subtract h modulo 2**64.
    mask=(1<<64)-1;basis=0
    for i in range(64):
        h=1<<i;m=(h-1)|h
        assert m==2*h-1
        for low in set([0,h-1]+[1<<k for k in range(i)]):
            for high in (0,h):
                for excess in (0,mask^m):
                    x=low|high|excess
                    got=(((x&m)^h)-h)&mask
                    assert got==(low-high)&mask==((x&(h-1))-(x&h))&mask;basis+=1
    return dict(index_domain=64,derived_basis_vectors=basis,proof='Masked input has low plus optional sign. Both original XOR-minus-sign and low-minus-signbit equal low-high modulo 2^64. Index/mode rejection precede shifts, unchanged.')
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--compiler',type=Path,required=True);ap.add_argument('--upstream-dir',type=Path,required=True);ap.add_argument('--report',type=Path,required=True);a=ap.parse_args();c=a.compiler.resolve();assert sha(c.read_bytes())==C and sha((R/'tests/linux_priority_arrays_stack_v1.py').read_bytes())==DEC
    raw=BASE.read_bytes();assert sha(raw)=='d047b6a352148a83c3c726b33b0bc2b093591547ed797b91c733ddef2ad68731';prior=json.loads(raw)
    lockraw=LOCK.read_bytes();assert sha(lockraw)==prior['source_lock']['sha256'];lock=json.loads(lockraw);up=[]
    for path,row in lock['source_files'].items():
        b=(a.upstream_dir/Path(path).name).read_bytes();assert len(b)==row['bytes'] and sha(b)==row['sha256'] and hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()==row['git_blob'];up.append(b)
    for name,row in lock['exact_excerpts'].items():
        b=(FIX/name).read_bytes();assert len(b)==row['bytes'] and sha(b)==row['sha256'] and any(b in q for q in up)
    run(sys.executable,R/'tools/author_linux_sign_extend_xor_v2.py','--check');sources={k:(R/'src'/(row[0]+'.hepta')).read_bytes() for k,row in PINS.items()};assert all(sha(sources[k])==row[1] for k,row in PINS.items());math=proof()
    a0=b'  fullmask:u64 = bit.or(lowmask,sign)\n  masked:u64 = bit.and(v,fullmask)\n  toggled:u64 = bit.xor(masked,sign)\n  result:u64 = int.sub.wrap(toggled,sign)\n'
    b0=b'  low:u64 = bit.and(v,lowmask)\n  signvalue:u64 = bit.and(v,sign)\n  result:u64 = int.sub.wrap(low,signvalue)\n'
    assert sources['v2'].count(a0)==2 and sources['v2'].replace(a0,b0)==sources['new']
    stack.NAMES=set(cmp.NAMES)
    with tempfile.TemporaryDirectory() as t:
        d=Path(t)
        def build(tag,b,pin=None):
            o=run(c,input=b,env={'PATH':''});assert o==run(c,input=b,env={'PATH':''}) and (pin is None or sha(o)==pin)
            ob=d/(tag+'.o');ob.write_bytes(o);so=d/(tag+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',ob,'-o',so);assert b'There are no relocations' in run('readelf','-Wr',so) and not run('nm','-u',so).strip()
            st=stack.analyze(so,2);assert st['engineering_pass']==2
            abi=d/(tag+'.abi');run('objcopy','--dump-section','.hia.abi='+str(abi),ob,d/(tag+'-copy.o'));assert ob.read_bytes()==o
            return so,o,st,abi.read_bytes()
        parts={k:build(k,b,PINS[k][2]) for k,b in sources.items()};assert parts['old'][3]==parts['v2'][3]==parts['new'][3]
        refs=[]
        for opt in ('0','2'):
            so=d/('c'+opt+'.so');run('gcc','-shared','-fPIC','-O'+opt,'-Wall','-Wextra','-Werror','-fsanitize=undefined','-fno-sanitize-recover=undefined',FIX/'oracle.c','-o',so);refs.append(so)
        ub=d/'ub';run('gcc','-O2','-Wall','-Wextra','-Werror','-fsanitize=undefined','-fno-sanitize-recover=undefined','-DUB_CONTROL',FIX/'oracle.c','-o',ub);ubs=[]
        for w,i in ((32,-1),(32,32),(64,-1),(64,64)):
            z=subprocess.run([str(ub),str(w),str(i)],capture_output=True,timeout=10);assert z.returncode!=0 and b'shift exponent' in z.stderr;ubs.append(dict(width=w,index=i,exit=z.returncode,diagnostic='shift exponent out of range'))
        exe=d/'guard';run('gcc','-O2','-std=gnu11','-Wall','-Wextra','-Werror','-pthread',R/'tests/linux_sign_extend_values_v1_stack.c','-o',exe,'-ldl');result={}
        for k,(so,ob,st,abi) in parts.items():
            out=d/(k+'.json');corpus=d/(k+'.bin');run(sys.executable,'-I','-S','-B',Path(cmp.__file__),'--native',so,'--original-o0',refs[0],'--original-o2',refs[1],'--output',out,'--corpus',corpus);res=json.loads(out.read_bytes());assert res==prior['comparison']
            guard=json.loads(run('sh','-c','ulimit -c 0; exec "$@"','guard',exe,so,corpus));assert guard==prior['actual_protected_thread'];result[k]=dict(object_sha256=sha(ob),static_stack=st,comparison=res,actual_guard=guard)
        assert (d/'old.bin').read_bytes()==(d/'v2.bin').read_bytes()==(d/'new.bin').read_bytes()
        # Eight source-level controls preserve the original refusal boundaries and test the replacement math.
        muts=[('wrong-32-index',0,b'compare.le(index,imax)',b'compare.lt(index,imax)'),('wrong-64-index',1,b'compare.le(index,imax)',b'compare.lt(index,imax)'),('wrong-32-sign',0,b'bit.xor(masked,sign)',b'bit.or(masked,sign)'),('wrong-64-sign',1,b'int.sub.wrap(toggled,sign)',b'int.add.wrap(toggled,sign)'),('wrong-32-mask',0,b'bit.or(lowmask,sign)',b'bit.and(lowmask,sign)'),('wrong-64-mask',1,b'bit.and(v,fullmask)',b'bit.or(v,fullmask)'),('wrong-32-mode',0,b'compare.eq(cm,zero)',b'compare.ne(cm,zero)'),('wrong-64-status',1,b'one2:u64 = const() {"value":1}',b'one2:u64 = const() {"value":0}')]
        old_muts=[('wrong-32-index',0,b'compare.le(index,imax)',b'compare.lt(index,imax)'),('wrong-64-index',1,b'compare.le(index,imax)',b'compare.lt(index,imax)'),('wrong-32-sign',0,b'compare.ne(signvalue,z)',b'compare.eq(signvalue,z)'),('wrong-64-sign',1,b'compare.ne(signvalue,z)',b'compare.eq(signvalue,z)'),('wrong-32-mask',0,b'int.sub.wrap(sign,one3)',b'int.add.wrap(sign,one3)'),('wrong-64-mask',1,b'bit.xor(lowmask,all)',b'bit.and(lowmask,all)'),('wrong-32-mode',0,b'compare.eq(cm,zero)',b'compare.ne(cm,zero)'),('wrong-64-status',1,b'one2:u64 = const() {"value":1}',b'one2:u64 = const() {"value":0}')]
        new_muts=[u for u in muts if u[0] not in ('wrong-32-sign','wrong-64-sign','wrong-32-mask','wrong-64-mask')]+[
            ('wrong-32-sign-analogue',0,b'bit.and(v,sign)',b'bit.or(v,sign)'),('wrong-64-sign-analogue',1,b'int.sub.wrap(low,signvalue)',b'int.add.wrap(low,signvalue)'),('wrong-32-mask-analogue',0,b'int.sub.wrap(sign,one3)',b'int.add.wrap(sign,one3)'),('wrong-64-mask-analogue',1,b'bit.and(v,lowmask)',b'bit.or(v,lowmask)')]
        orig=[cmp.oracle(x) for x in refs];controls={}
        for tag,ms in [('old',old_muts),('v2',muts),('new',new_muts)]:
            new=sources[tag];good=cmp.native(parts[tag][0])
            for label,mode,left,right in ms:
                a0=new.index(b'fn '+cmp.NAMES[mode].encode()+b'(');b0=new.index(b'\nend\n',a0)+5;body=new[a0:b0];assert body.count(left)==1
                so,ob,st,abi=build(tag+'-'+label,new[:a0]+body.replace(left,right)+new[b0:]);assert abi==parts[tag][3];bad=cmp.native(so)
                for m,x,i in cmp.cases():
                    valid,want=cmp.model(m,x,i);expected=(int(valid),want);got=(bad[m](x,i,0),bad[m](x,i,1))
                    if expected!=got:
                        assert m==mode and (good[m](x,i,0),good[m](x,i,1))==expected
                        if valid:assert all(y[m](x,i)==want for y in orig)
                        controls[tag+'-'+label]=dict(mode=m,value=x,index=i,expected=expected,observed=got,object_sha256=sha(ob),strict_pass=st['engineering_pass']);break
                else:raise AssertionError(label)
        report=dict(status='PASS_ORDINARY_SIGN_EXTEND_LOW_MINUS_SIGN',compiler_sha256=C,decoder_sha256=DEC,pins=PINS,original_receipt_sha256=sha(raw),source_lock_sha256=sha(lockraw),exact_abi_sha256=sha(parts['new'][3]),proof=math,results=result,original_c_ub_controls=ubs,compiled_source_negative_controls=controls,full_linux='HOLD',scope='Only the prior two anonymous supplied integer sign extension entries. Strict complete static before any call including each mutant; no new typed admission, no production/system/kernel/pointer operations. Prior actual typed admission and raw controls remain historical, not re-executed.')
        a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(dict(status=report['status'],proof=math,old=result['old']['comparison'],controls=len(controls))))
if __name__=='__main__':main()
