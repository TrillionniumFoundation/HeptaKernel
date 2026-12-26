#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Same ABI anonymous CRC value alternate: fixed output path, unchanged gate."""
import argparse,ctypes as C,json,re,struct,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_supplied_crc64_values_v1_native import ROOT,N,LOCK,BE,UA,IMP,B_TABLE,R_TABLE,cases,data,model,ccode,native,call
from test_linux_sched_supplied_crc64_stack_v1 import HOST,PRIOR,ENTRIES,names_count,check_guard
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked
from linux_sched_supplied_xxh64_stack_decoder_v1 import analyze
ALT=ROOT/'src/linux_sched_supplied_crc64_stack_alt_v1.hepta'
OLDSTACK=ROOT/'validation/native-linux-sched-supplied-crc64-stack-v1-20261224/receipt.json'
ALT_IMP={'native_linux_crc64_be_byte_value_v1':1}
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--qemu-i386',type=Path,required=True);p.add_argument('--source-bundle',type=Path,required=True);p.add_argument('--build',type=Path,required=True);a=p.parse_args()
    root=a.source_bundle.resolve();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir());co=a.compiler.resolve();q=a.qemu_i386.resolve();lock=json.loads(LOCK.read_text());assert sha(co.read_bytes())==PIN and sha(q.read_bytes())==lock['qemu_i386_sha256']
    prior=PRIOR.read_bytes();old_stack=OLDSTACK.read_bytes();assert sha(prior)=='9b118d71341ef2dbc5215b23dc659567eeb392d372996978851306ab656f0556' and sha(old_stack)=='1234bba142cfa2b7c63238afcf8784a354072a8a82939ea7e8ecd48c8c1a68d7'
    r=json.loads(prior);st=json.loads(old_stack)
    for n,d in lock['paths'].items():
        x=(root/n).read_bytes();assert (len(x),sha(x),blob(x))==(d['bytes'],d['sha256'],d['blob'])
    old=(ROOT/'src'/(N+'.hepta')).read_bytes();alt=ALT.read_bytes();be=(root/BE).read_bytes();ua=(root/UA).read_bytes()
    assert sha(old)==r['source_sha256']
    raw=[(old,'old',IMP),(alt,'alt',ALT_IMP),(be,'be',{}),(ua,'unaligned',{})]
    pairs=[[compile_hia(co,x,b,tag+'-'+k,i) for k in ('a','b')] for x,tag,i in raw]
    assert all(x.read_bytes()==y.read_bytes() for x,y in pairs) and [sha(pairs[i][0].read_bytes()) for i in (0,2,3)]==[r['native_object_sha256'],r['providers'][BE],r['providers'][UA]]
    libs=[linked([pairs[0][0],pairs[2][0],pairs[3][0]],b,'old'),linked([pairs[1][0],pairs[2][0]],b,'alt-0'),linked([pairs[2][1],pairs[1][1]],b,'alt-1')]
    fs=[(native(l,'be'),native(l,'nvme')) for l in libs]
    rs=cases();expected=[];split=0
    for j,(n,o,m,seed) in enumerate(rs):
        d=data(n,m,seed);x=model(d,seed);y=model(d,seed,True);z=model(d,seed,True,True);expected += [x,y,z]
        for f,g in fs:assert call(f,d,seed,o)==x and call(g,d,seed,o)==z and call(g,d,seed^MAX,o)^MAX==y
        if j%23==0:
            for f,g in fs[1:]:
                k=n//2;assert call(f,d[k:],call(f,d[:k],seed,o),o)==x and call(g,d[k:],call(g,d[:k],seed,o),o)==z;split+=2
    for f,g in fs[1:]:
        assert call(f,b'123456789',0,3)==0x6c40df5f0b497347 and call(g,b'123456789',0,3)==0xae8b14860a799888
    transcript=struct.pack('<'+'Q'*len(expected),*expected);assert sha(transcript)==r['transcript_sha256']
    generated=[];gs=root/'lib/crc/gen_crc64table.c'
    for opt in ('O0','O2'):
        elf=b/('gen-'+opt);run(['gcc','-'+opt,gs,'-o',elf]);generated.append(run([elf]))
    assert generated[0]==generated[1] and sha(generated[0])==r['original_generated_table_sha256']
    table=generated[0].decode();assert [int(x,16) for x in re.findall(r'0x([0-9a-fA-F]{16})ULL',table)]==B_TABLE+R_TABLE
    cp=b/'original.c';cp.write_text(ccode(root,table,rs));profiles={}
    for w in (32,64):
        target=['-m32','-ffreestanding','-fno-builtin','-fno-pie','-no-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start'] if w==32 else ['-m64','-fno-builtin']
        for label,opt,flags in [('O0','O0',[]),('O2','O2',[]),('UB','O1',['-fsanitize=undefined','-fsanitize-undefined-trap-on-error'])]:
            elf=b/f'original-{w}-{label}.elf';run(['gcc',*target,'-'+opt,*flags,cp,'-o',elf]);hdr=run(['readelf','-Wh',elf]);assert (b'ELF32' in hdr and b'Intel 80386' in hdr) if w==32 else (b'ELF64' in hdr and b'Advanced Micro Devices X86-64' in hdr)
            out=run([q,elf] if w==32 else [elf]);assert out==transcript;profiles[f'{w}-{label}']={'rows':len(rs),'elf_sha256':sha(elf.read_bytes()),'output_sha256':sha(out)}
    bad=0
    for fpair in fs[1:]:
        for f in fpair:
            y=C.create_string_buffer(b'\x57'*32);before=bytes(y)
            for il,ol in ((16385,8),(MAX,8),(0,0),(0,7),(0,9),(1,7),(1,9),(16385,7)):
                assert f(None,il,MAX,C.addressof(y)+8,ol)==ERR and bytes(y)==before;bad+=1
            assert f(None,0,MAX,C.addressof(y)+8,8)==0 and struct.unpack_from('<Q',bytes(y),8)[0]==MAX
    neg=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),str(pairs[1][0])],capture_output=True);assert neg.returncode and b'native_linux_crc64_be_byte_value_v1' in neg.stderr
    muts=[]
    for name,ms in [('reflected-poly',alt.replace(b'poly:u64 = const() {"value":11127430586519243189}',b'poly:u64 = const() {"value":11127430586519243188}')),('missing-complement',alt.replace(b'answer:u64 = select(fmt,reversed,crc)',b'answer:u64 = select(fmt,crc,reversed)')),('output-zero',alt.replace(b'v_b:u8 = int.cast(part) {"mode":"wrap"}',b'v_b:u8 = const() {"value":0}'))]:
        assert ms!=alt;mo=compile_hia(co,ms,b,name,ALT_IMP);g=native(linked([mo,pairs[2][0]],b,name),'nvme');assert call(g,b'123456789',0,3)!=0xae8b14860a799888;muts.append(name)
    names,count=names_count([alt,be]);results=[]
    for k in (0,1):
        so=b/f'alt-{k}.so';assert b'There are no relocations' in run(['readelf','-Wr',so]);static=analyze(so,count,names);guard,eh=check_guard(b,so,k)
        results.append({'order':k,'static':static,'guard':guard,'library_sha256':sha(so.read_bytes()),'consumer_sha256':eh})
    guarded=all(x['guard']['status']=='PASS' for x in results);gate=all(x['static']['entries'][n]['old_16KiB_engineering_bound_pass'] for x in results for n in ENTRIES)
    rec=dict(status='PASS' if guarded and gate else 'HOLD',scope='same mutually exclusive anonymous CRC64 numerical value ABI; fixed explicit little-endian result output only, no actual device/system/IRQ/security',historical_repeated_rows=len(rs),old_native_core_calls=3*len(rs),new_native_core_calls=6*len(rs),new_split_checks=split,actual_sequential_KUnit_value_assertions=2*len(rs)*len(profiles),original_C_profiles=profiles,original_generated_table_sha256=sha(generated[0]),transcript_sha256=sha(transcript),prior_value_receipt_sha256=sha(prior),prior_stack_receipt_sha256=sha(old_stack),old_entries=[{n:t['static']['entries'][n] for n in sorted(ENTRIES)} for t in st['results']],source_sha256=sha(alt),native_object_sha256=sha(pairs[1][0].read_bytes()),typed_relocations=1,invalid_no_write_calls=bad,null_empty_calls=4,compiled_mutants=muts,missing_BE_provider_refused=True,results=results,guarded_host_pass=guarded,old_engineering_gate_pass=gate,actual_KUnit_suite_runs=0,production_promoted=False,live_kernel_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(rec,indent=2,sort_keys=True)+'\n');print(json.dumps({'status':rec['status'],'rows':len(rs),'guards':[x['guard'] for x in results],'entries':[{n:x['static']['entries'][n] for n in sorted(ENTRIES)} for x in results]},sort_keys=True))
if __name__=='__main__':main()
