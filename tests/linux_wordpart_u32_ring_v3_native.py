#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Strict-first full original ordinary word-part and ILP32 caller replay."""
import argparse,hashlib,json,subprocess,sys,tempfile
from pathlib import Path
import linux_wordpart_values_v1_compare as cmp
import linux_wordpart_ilp32_values_v1_compare as ilp
import linux_priority_arrays_stack_v1 as stack
R=Path(__file__).resolve().parents[1]
C='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07';DEC='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
Q='3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443'
PINS={'old':('linux_wordpart_values_v1','19e98979a8912129cf9ffe3e097607db8fa804b59a360141cee8d5d32b7614b9','bd3ebbf761704d7e6e27584ad43ed4bcd3ae1b89679e19a9bb27ec36c4091bd3'),'new':('linux_wordpart_identities_v2','3c920b4d193d0d18ae4bca0f5401d4612c1a771a97c16eac080ca7f03e1f7255','90dd950e53054a457d509daea053bc5df6381419baa1648b5cbf9970a50568c0'),'opt':('linux_wordpart_u32_ring_v3','636bb4719108505fcbff44642256ed57d9f4941f37337544d6a9bbc40a2da810','4404108ddd57227e13ce3746400751244a2c86457051494bee1f60d6f5e983bc'),'caller':('linux_wordpart_ilp32_values_v1','5a2c962d61005c4916855a3590e9bd1e6dc71e410253635106a39768a4b66c73','a49cbf2b6d337e1168b73464444be346d7d8cce9b19447abfa05b17d36c0f42d')}
BASE=R/'docs/evidence/native-linux-wordpart-values-v1.json';IBASE=R/'docs/evidence/native-linux-wordpart-ilp32-values-v1.json';LOCK=R/'compatibility/native-linux-wordpart-values-v1-source-lock.json';ILOCK=R/'compatibility/native-linux-wordpart-ilp32-values-v1-source-lock.json'
FIX=R/'tests/fixtures/linux_wordpart_values_v1';IFIX=R/'tests/fixtures/linux_wordpart_ilp32_values_v1'
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*a,**kw):return subprocess.run(list(map(str,a)),capture_output=True,timeout=180,check=True,**kw).stdout
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--qemu-i386',type=Path,required=True);p.add_argument('--upstream-dir',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();c=a.compiler.resolve();q=a.qemu_i386.resolve();assert sha(c.read_bytes())==C and sha(q.read_bytes())==Q and sha((R/'tests/linux_priority_arrays_stack_v1.py').read_bytes())==DEC
    b=BASE.read_bytes();ib=IBASE.read_bytes();assert sha(b)=='b6601ea1a3a50b9a7bfcdd506492e6a3edd6bb0b08962531cf487764223bb025' and sha(ib)=='91d7235d7aab39c2dde83a65e127ead212ac1120a70b1107025fbcaa6f10213b';prior=json.loads(b);iprior=json.loads(ib)
    l=LOCK.read_bytes();il=ILOCK.read_bytes();assert sha(l)==prior['source_lock']['sha256'] and sha(il)==iprior['source_lock']['sha256'];lock=json.loads(l);lk=json.loads(il);assert sha(l)==lk['prior_source_lock']['sha256']
    z=next(iter(lock['source_files'].values()));u=(a.upstream_dir/z['local_name']).read_bytes();assert sha(u)==z['sha256'] and len(u)==z['bytes'] and hashlib.sha1(b'blob '+str(len(u)).encode()+b'\0'+u).hexdigest()==z['git_blob'];x=lk['original_excerpt'];ex=(R/x['path']).read_bytes();assert sha(ex)==x['sha256'] and len(ex)==x['bytes'] and ex in u
    sources={k:(R/'src'/(r[0]+'.hepta')).read_bytes() for k,r in PINS.items()};assert all(sha(v)==PINS[k][1] for k,v in sources.items());assert sha(sources['old'])==lk['existing_provider']['source']['sha256'];run(sys.executable,R/'tools/author_linux_wordpart_identities_v2.py','--check');run(sys.executable,R/'tools/author_linux_wordpart_u32_ring_v3.py','--check')
    # Logical right shift of an unsigned 64-bit word by 32 already lies within 32 bits; x|x=x for every word.
    values=[0,(1<<64)-1]+[1<<i for i in range(64)]+[((1<<64)-1)^(1<<i) for i in range(64)]
    for v in values:assert (v>>32)==((v>>32)&0xffffffff) and (v|v)==v
    M=(1<<32)-1;assert 72340172838076673&M==16843009
    for v in values+list(range(65536)):
        assert ((v*72340172838076673)&M)==(((v&M)*16843009)&M)
    with tempfile.TemporaryDirectory() as t:
        d=Path(t)
        def obj(tag,raw,pin=None):
            bb=run(c,input=raw,env={'PATH':''});assert bb==run(c,input=raw,env={'PATH':''}) and (pin is None or sha(bb)==pin);o=d/(tag+'.o');o.write_bytes(bb)
            abi=d/(tag+'.abi');run('objcopy','--dump-section','.hia.abi='+str(abi),o,d/(tag+'-copy.o'));assert o.read_bytes()==bb;return o,abi.read_bytes(),sha(bb)
        objects={k:obj(k,v,PINS[k][2]) for k,v in sources.items()};assert objects['old'][1]==objects['new'][1]==objects['opt'][1]
        def graph(tag,objs,caller=False):
            so=d/(tag+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',*objs,'-o',so);assert b'There are no relocations' in run('readelf','-Wr',so) and not run('nm','-u',so).strip();stack.NAMES=set(cmp.NAMES)|({ilp.NAME} if caller else set());st=stack.analyze(so,len(stack.NAMES));assert st['engineering_pass']==len(stack.NAMES) and st['engineering_hold']==0;return so,st
        parts={};relocs=run('readelf','-Wr',objects['caller'][0]).decode();assert relocs.count('R_X86_64_PLT32')==1 and 'native_linux_repeat_byte_u32_value_v1' in relocs
        for k in ('old','new','opt'):
            o=objects[k][0];co=objects['caller'][0];parts[k]=graph(k,[o]);parts[k+'F']=graph(k+'F',[o,co],True);parts[k+'R']=graph(k+'R',[co,o],True)
        refs=[]
        for opt in ('0','2'):
            so=d/('C'+opt+'.so');run('gcc','-shared','-fPIC','-O'+opt,'-Wall','-Wextra','-Werror','-fsanitize=undefined','-fno-sanitize-recover=undefined',FIX/'oracle.c','-o',so);refs.append(so)
        guards={}
        for tag,stem in [('base','linux_wordpart_values_v1'),('ilp','linux_wordpart_ilp32_values_v1')]:
            exe=d/('guard-'+tag);run('gcc','-O2','-std=gnu11','-Wall','-Wextra','-Werror','-pthread',R/'tests'/(stem+'_stack.c'),'-o',exe,'-ldl');guards[tag]=exe
        result={};all_irows=[]
        for tag,(so,st) in parts.items():
            report=d/(tag+'.json');corpus=d/(tag+'.bin');is_ilp=len(tag)>3;ref=iprior if is_ilp else prior;g='ilp' if is_ilp else 'base'
            if is_ilp:
                rows=d/(tag+'-rows.inc');run(sys.executable,'-I','-S','-B',Path(ilp.__file__),'--native',so,'--rows',rows,'--output',report,'--corpus',corpus);all_irows.append(rows.read_bytes())
            else:run(sys.executable,'-I','-S','-B',Path(cmp.__file__),'--native',so,'--original-o0',refs[0],'--original-o2',refs[1],'--output',report,'--corpus',corpus)
            comp=json.loads(report.read_bytes());assert comp==ref['comparison'];gout=json.loads(run('sh','-c','ulimit -c 0; exec "$@"','guard',guards[g],so,corpus));assert gout==ref['actual_protected_thread'];result[tag]=dict(static_stack=st,comparison=comp,guard=gout)
        assert (d/'old.bin').read_bytes()==(d/'new.bin').read_bytes()==(d/'opt.bin').read_bytes() and len(set(all_irows))==1
        assert len({(d/(k+'.bin')).read_bytes() for k in ('oldF','oldR','newF','newR','optF','optR')})==1
        (d/'rows.inc').write_bytes(all_irows[0]);i386={}
        for k,opt,bad in [('o0','-O0',False),('o2','-O2',False),('wrong','-O2',True)]:
            exe=d/(k+'.elf');flags=['-m32','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start',opt,'-Wall','-Wextra','-Werror']+(['-DWRONG_EXPECT'] if bad else []);run('gcc',*flags,'-I',d,IFIX/'oracle.c','-o',exe);hdr=run('readelf','-Wh',exe);assert b'ELF32' in hdr and b'Intel 80386' in hdr
            z=subprocess.run([str(q),str(exe)],capture_output=True,timeout=30);assert z.returncode==(1 if bad else 0) and not z.stdout and not z.stderr;i386[k]=dict(elf_sha256=sha(exe.read_bytes()),exit=z.returncode,rows=iprior['comparison']['original_rows_per_i386_profile'] if not bad else 0)
        # Preserve every original six source controls and three caller controls plus wrong provider, strict first.
        muts=[('upper32-shift',0,b'{"value":32}',b'{"value":16}'),('lower32-mask',1,b'{"value":4294967295}',b'{"value":65535}'),('upper16-shift',2,b'{"value":16}',b'{"value":8}'),('lower16-mask',3,b'{"value":65535}',b'{"value":255}'),('repeat-factor',4,b'{"value":72340172838076673}',b'{"value":16843009}'),('repeat32-mask',5,b'{"value":4294967295}',b'{"value":65535}')]
        negative={}
        historical=json.loads((R/'validation/native-linux-wordpart-identities-v2-20261225/report.json').read_bytes())['compiled_source_negative_controls']
        for k in ('new','opt'):
            new=sources[k];good=cmp.native(parts[k][0]);cs=[cmp.oracle(x) for x in refs]
            for tag,m,aa,bb in muts:
                if k=='opt' and tag=='repeat32-mask':aa,bb=b'  out:u64 = int.cast(product) {"mode":"wrap"}',b'  mask:u32 = const() {"value":65535}\n  narrowed:u32 = bit.and(product,mask)\n  out:u64 = int.cast(narrowed) {"mode":"wrap"}'
                i=new.index(b'fn '+cmp.NAMES[m].encode()+b'(');j=new.index(b'\nend\n',i)+5;r=new[i:j];assert r.count(aa)==1;o,_,h=obj(k+"-"+tag,new[:i]+r.replace(aa,bb)+new[j:]);so,st=graph(k+"-"+tag,[o]);f=cmp.native(so)
                for mode,v in cmp.cases():
                    want=cmp.model(mode,v);got=f[mode](v)
                    if got!=want:
                        assert mode==m and good[mode](v)==want and all(y['wide'][mode](v)==want for y in cs);negative[k+'-'+tag]=dict(mode=mode,value=v,expected=want,observed=got,object_sha256=h,strict_pass=st['engineering_pass']);break
                else:raise AssertionError(tag)
            good=ilp.native(parts[k+'F'][0])[0];cmuts={'wrong-factor':(b'{"value":16843009}',b'{"value":72340172838076673}'),'wrong-wide-multiply':(b'int.mul.wrap(wv,factor)',b'int.add.wrap(wv,factor)'),'wrong-profile':(b'compare.eq(cp,one)',b'compare.ne(cp,one)')}
            for tag,(aa,bb) in cmuts.items():
                call=sources['caller'];assert call.count(aa)==1;o,_,h=obj(k+"-"+tag,call.replace(aa,bb));so,st=graph(k+"-"+tag,[objects[k][0],o],True);f=ilp.native(so)[0]
                for row in ilp.cases():
                    want=ilp.model(*row);got=f(*row)
                    if got!=want:assert good(*row)==want;negative[k+'-'+tag]=dict(row=row,expected=want,observed=got,object_sha256=h,strict_pass=st['engineering_pass']);break
                else:raise AssertionError(tag)
            aa=b'  out:u64 = bit.and(product,mask)';bb=b'  out:u64 = bit.or(product,mask)'
            if k=='opt':aa=b'  out:u64 = int.cast(product) {"mode":"wrap"}';bb=b'  mask:u32 = const() {"value":4294967295}\n  forced:u32 = bit.or(product,mask)\n  out:u64 = int.cast(forced) {"mode":"wrap"}'
            assert new.count(aa)==1;o,_,h=obj(k+'-wrong-provider',new.replace(aa,bb));so,st=graph(k+'-wrong-provider',[o,objects['caller'][0]],True);f=ilp.native(so)[0]
            for row in ilp.cases():
                want=ilp.model(*row);got=f(*row)
                if got!=want:assert good(*row)==want;negative[k+'-wrong-provider']=dict(row=row,expected=want,observed=got,object_sha256=h,strict_pass=st['engineering_pass']);break
            else:raise AssertionError('wrong-provider')
        for name,v in negative.items():
            old=historical[name.split('-',1)[1]];assert all(json.loads(json.dumps(v[k]))==old[k] for k in v if k in ('mode','value','row','expected','observed'))
        out=dict(status='PASS_ORDINARY_WORDPART_U32_RING_V3',compiler_sha256=C,decoder_sha256=DEC,qemu_i386_sha256=Q,pins=PINS,old_receipt_sha256=sha(b),old_ilp_receipt_sha256=sha(ib),original_provider_abi_sha256=sha(objects['old'][1]),unchanged_caller_abi_sha256=sha(objects['caller'][1]),single_original_caller_plt32=True,identity_basis_vectors=len(values),low32_ring_checks=len(values)+65536,results=result,actual_i386_original_C=i386,compiled_source_negative_controls=negative,full_linux='HOLD',scope='Exact original ordinary unsigned upper/lower word parts and repeat byte numerical values, including prior ILP32 copied integer caller; new candidate modifies only repeat_byte_u32. Nine complete strict graphs before any execution, original C profiles and protected stack and 20 source controls. Original typed admission/raw controls historical, not rerun. No real system, data symbols, or production adoption.')
        a.report.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print(json.dumps(dict(status=out['status'],standalone=prior['comparison'],ilp=iprior['comparison'],controls=len(negative))))
if __name__=='__main__':main()
