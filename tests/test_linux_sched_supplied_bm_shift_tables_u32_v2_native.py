#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Anonymous numeric shift tables only; widen finite full-u32 output contract."""
import argparse,ctypes as C,hashlib,itertools,json,random,struct,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,ERR,MAX
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_supplied_bm_shift_tables_v1_native import ROOT,LOCK as ORIGINAL_LOCK,SRC as OLD,IMPS,extract,model,wrapped_code,native,get as oldget
LOCK=ROOT/'compatibility/native-linux-sched-supplied-bm-shift-tables-u32-v2-lock.json';SRC=ROOT/'src/linux_sched_supplied_bm_shift_tables_u32_v2.hepta';OLD_RECEIPT=ROOT/'validation/native-linux-sched-supplied-bm-shift-tables-v1-20261224/receipt.json'
def get(lib):
    f=lib.native_linux_sched_supplied_bm_shift_tables_u32_v2;f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t,C.c_uint64];f.restype=C.c_uint64;return f
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--qemu-i386',type=Path,required=True);p.add_argument('--original',type=Path,required=True);p.add_argument('--provider-root',type=Path,required=True);p.add_argument('--build',type=Path,required=True);a=p.parse_args()
    lock=json.loads(LOCK.read_bytes());prev=lock['prior'];ol=json.loads(ORIGINAL_LOCK.read_bytes());assert not lock['deployment'] and sha(ORIGINAL_LOCK.read_bytes())==prev['original_lock_sha256'] and sha(a.compiler.read_bytes())==ol['compiler_sha256']==PIN and sha(a.qemu_i386.read_bytes())==ol['qemu_i386_sha256']
    assert sha(OLD.read_bytes())==prev['source_sha256'] and blob(OLD.read_bytes())==prev['source_blob'] and sha(OLD_RECEIPT.read_bytes())==prev['receipt_sha256'] and blob(OLD_RECEIPT.read_bytes())==prev['receipt_blob']
    root=a.original.resolve();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir())
    for path,id in ol['linux']['paths'].items():
        d=(root/path).read_bytes();assert sha(d)==id['sha256'] and blob(d)==id['blob']
    pr=ol['provider'];provider=(a.provider_root/pr['path']).read_bytes();assert sha(provider)==pr['sha256'] and blob(provider)==pr['blob']
    body,ctype=extract(root)
    # Retain the entire exact previous anonymous corpus.
    rng=random.Random(0xb3256);patterns={bytes([x]) for x in range(256)}
    for n in range(1,7):patterns.update(bytes(x) for x in itertools.product((0,65,97),repeat=n))
    for n in range(1,5):patterns.update(bytes(x) for x in itertools.product((0xdf,0xbf,0xff,0xf7),repeat=n))
    for n in range(1,65):
        patterns.update((bytes(n),bytes([97])*n,bytes([65,97])*(n//2)+bytes([65])*(n%2),bytes(range(n)),
                         bytes((i*17+n)&255 for i in range(n)),bytes(rng.randrange(256) for _ in range(n))))
    for _ in range(512):patterns.add(bytes(rng.randrange(256) for _ in range(rng.randrange(1,65))))
    old_patterns=set(patterns);assert len(old_patterns)==2547
    # Every new length, plus repeated and periodic boundary patterns.
    for n in range(65,257):
        patterns.add(bytes(rng.randrange(256) for _ in range(n)))
    for n in (65,127,128,129,254,255,256):
        patterns.update((bytes(n),bytes([97])*n,bytes([65,97])*(n//2)+bytes([65])*(n%2),bytes(range(n)),
                         bytes((i*17+n)&255 for i in range(n)),bytes([0xdf,0xbf])*(n//2)+bytes([0xdf])*(n%2)))
    rows=[(p,f) for p in sorted(patterns) for f in (0,2)];columns=sum(256+len(p) for p,f in rows)
    cp=b/'original-table-only-u32.c';c=wrapped_code(body,ctype,rows);assert c.count('good_shift[64]')==1 and c.count('local[64]')==1
    cp.write_text(c.replace('good_shift[64]','good_shift[256]').replace('local[64]','local[256]'))
    profiles={};outputs={}
    for width in (32,64):
        target=['-m32','-ffreestanding','-fno-builtin','-fno-pie','-no-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start'] if width==32 else ['-m64','-fno-builtin']
        for label,opt,flags in [('O0','O0',[]),('O2','O2',[]),('UB','O1',['-fsanitize=undefined','-fsanitize-undefined-trap-on-error'])]:
            exe=b/f'orig-{width}-{label}.elf';run(['gcc',*target,'-'+opt,*flags,cp,'-o',exe]);hdr=run(['readelf','-Wh',exe]);assert (b'ELF32' in hdr and b'Intel 80386' in hdr) if width==32 else (b'ELF64' in hdr and b'Advanced Micro Devices X86-64' in hdr)
            raw=run([a.qemu_i386.resolve(),exe] if width==32 else [exe]);assert len(raw)==4*columns
            if width in outputs:assert raw==outputs[width]
            else:outputs[width]=raw
            profiles[f'{width}-{label}']=dict(elf_sha256=sha(exe.read_bytes()),output_sha256=sha(raw),numeric_table_rows=len(rows))
    assert outputs[32]==outputs[64]
    source=SRC.read_bytes();objs=[];libs=[]
    for tag in ('a','b'):
        caller=compile_hia(a.compiler.resolve(),source,b,'caller-'+tag,IMPS);prov=objbuild(a.compiler.resolve(),provider,b,'provider-'+tag);assert sha(prov.read_bytes())==pr['native_object_sha256'];objs.append((caller,prov));libs.append(linked([caller,prov],b,'linked-'+tag))
    assert all(x.read_bytes()==y.read_bytes() for x,y in zip(*objs)) and (b/'linked-a.so').read_bytes()==(b/'linked-b.so').read_bytes();fs=[get(l) for l in libs+[linked(list(reversed(objs[0])),b,'reverse')]]
    oldobj=compile_hia(a.compiler.resolve(),OLD.read_bytes(),b,'old-v1',IMPS);assert sha(oldobj.read_bytes())==prev['native_object_sha256'];old=oldget(linked([oldobj,objs[0][1]],b,'old-v1'))
    digest=hashlib.sha256();pos=0;lengths=set();old_domain=new_domain=shift255=shift256=wide_rows=0
    for i,(p,flag) in enumerate(rows):
        want=model(p,flag);out=struct.unpack_from('<'+'I'*len(want),outputs[64],pos);pos+=4*len(want)
        assert out==want and all(native(f,p,flag,i%8)==(0,want) for f in fs);lengths.add(len(p))
        if p in old_patterns:assert native(old,p,flag,i%8)==(0,want);old_domain+=1
        else:assert len(p)>64 and native(old,p,flag,i%8)==(ERR,None);new_domain+=1
        shift255+=want.count(255);shift256+=want.count(256);wide_rows+=len(p)==256
        assert all(1<=q<=len(p) for q in want)
        digest.update(struct.pack('<HB',len(p),flag)+p+struct.pack('<'+'I'*len(want),*want))
    assert old_domain==5094 and old_domain+new_domain==len(rows) and pos==4*columns and len(lengths)==256 and shift255 and shift256
    guards=[(b'',0,None),(bytes(257),0,None),(b'a',1,None),(b'a',3,None),(b'a',8,None),(b'a',MAX,None),
      (b'a',0,0),(bytes(256),0,2047),(bytes(256),0,2049),(bytes(256),2,4*(256+255))]
    for p,f,n in guards:assert all(native(g,p,f,3,n)==(ERR,None) for g in fs)
    muts={
        'narrow_second_byte':(b'v1:u8 = int.cast(high1) {"mode":"wrap"}',b'v1:u8 = const() {"value":0}',bytes(256),0),
        'old_cap':(b'cap:u64 = const() {"value":256}\n  base:u64',b'cap:u64 = const() {"value":64}\n  base:u64',bytes(65),0),
        'wrong_good_initializer':(b'call(out,base,one)',b'call(out,base,n)',bytes(256),0)}
    for label,(oldb,newb,p,flag) in muts.items():
        assert source.count(oldb)==1;mo=compile_hia(a.compiler.resolve(),source.replace(oldb,newb),b,'mut-'+label,IMPS);f=get(linked([mo,objs[0][1]],b,'mut-'+label));assert native(f,p,flag)!=(0,model(p,flag))
    miss=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),str(objs[0][0])],capture_output=True);assert miss.returncode and all(s in miss.stderr.decode() for s in IMPS)
    wrong=provider.replace(b'answer:u64 = select(is_lower,upper,value)',b'answer:u64 = select(is_lower,value,value)',1);assert wrong!=provider;wo=objbuild(a.compiler.resolve(),wrong,b,'wrong-provider');wrongf=get(linked([objs[0][0],wo],b,'wrong-provider'))
    assert native(wrongf,b'a'*65,2)!=(0,model(b'a'*65,2))
    report=dict(status='PASS',scope='anonymous supplied pattern bounded numeric shift tables only, full original u32 LE encoding at expanded size limit, no search/matcher/actual filtering',
        comparison_cases=len(rows),numeric_table_entries=columns,old_complete_corpus_exact_rows=old_domain,expanded_length_rows=new_domain,old_cap_preserved_refusals=new_domain,all_lengths_1_through_256=len(lengths)==256,
        shift_value_255_entries=shift255,shift_value_256_entries=shift256,length_256_rows=wide_rows,actual_original_c_profiles=profiles,adapter_refusals_no_write=len(guards),compiled_mutants=list(muts),actual_typed_relocations=2,missing_provider_link_refused=True,compiled_wrong_provider_detected=True,
        source_sha256=sha(source),native_object_sha256=sha(objs[0][0].read_bytes()),prior_object_sha256=sha(oldobj.read_bytes()),provider_identities={'ctype':{'source_sha256':sha(provider),'object_sha256':sha(objs[0][1].read_bytes())}},
        native_cold_objects_identical=True,linked_shared_cold_identical=True,reverse_link_semantics_match=True,source_lock_sha256=sha(LOCK.read_bytes()),original_table_excerpt_sha256=sha(body.encode()),compiler_sha256=PIN,qemu_i386_sha256=ol['qemu_i386_sha256'],transcript_sha256=digest.hexdigest(),
        full_upstream_verified=True,actual_matcher_calls=0,actual_textsearch_registry_calls=0,live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
