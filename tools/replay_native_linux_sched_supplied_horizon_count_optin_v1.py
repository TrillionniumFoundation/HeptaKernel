#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Opt-in offline replay from exact remote ordinary numerical source bundle; no kernel runtime."""
import argparse,ctypes as C,hashlib,json,random,re,struct,subprocess,sys
from pathlib import Path
sys.dont_write_bytecode=True
MANIFEST=Path(__file__).resolve().parents[1]/'compatibility/native-linux-sched-supplied-horizon-count-optin-v1.json'
FMT=b'%lu.%02lu %lu.%02lu %lu.%02lu %u/%d'
MASK32=(1<<32)-1;MASK64=(1<<64)-1;ERR=(1<<64)-22
def sha(v):return hashlib.sha256(v).hexdigest()
def blob(v):return hashlib.sha1(('blob %d\0'%len(v)).encode()+v).hexdigest()
def run(cmd,**kw):return subprocess.run([str(x) for x in cmd],check=True,capture_output=True,**kw).stdout
def verify_bytes(r,d):
    assert (len(d),sha(d),blob(d))==(r['bytes'],r['sha256'],r['git_blob'])
def main():
    p=argparse.ArgumentParser();p.add_argument('--bundle',type=Path,required=True);p.add_argument('--compiler',type=Path,required=True);p.add_argument('--qemu-i386',type=Path,required=True);p.add_argument('--build',type=Path,required=True);a=p.parse_args()
    bundle=a.bundle.resolve();b=a.build.resolve();co=a.compiler.resolve();qemu=a.qemu_i386.resolve();m=json.loads(MANIFEST.read_text());assert m['deployment'] is False
    assert sha(co.read_bytes())==m['compiler_sha256'] and sha(qemu.read_bytes())==m['qemu_i386_sha256']
    assert b!=bundle and bundle not in b.parents;b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir())
    rows=m['rows'];assert len(rows)==26 and len({r['bundle_path'] for r in rows})==26
    assert {str(x.relative_to(bundle)) for x in bundle.rglob('*') if x.is_file()}=={r['bundle_path'] for r in rows}
    for r in rows:verify_bytes(r,(bundle/r['bundle_path']).read_bytes())
    try:verify_bytes(rows[0],(bundle/rows[0]['bundle_path']).read_bytes()+b'\n')
    except AssertionError:pass
    else:raise AssertionError('changed blob accepted')
    mods=[r for r in rows if r['kind']=='hia'];assert len(mods)==19
    objects=[];cold=[]
    for tag in ('a','b'):
        d=b/tag;d.mkdir();paths=[]
        for r in mods:
            n=r['module'];src=(bundle/r['bundle_path']).read_bytes();o=d/(n+'.o');o.write_bytes(run([co],input=src,env={'PATH':''}));assert sha(o.read_bytes())==r['object_sha256']
            syms=run(['nm','-u',o]).decode().split();assert set(syms[1::2])==set(r['typed_relocations'])
            rel=run(['readelf','-Wr',o]).decode();assert rel.count('R_X86_64_PLT32')==sum(r['typed_relocations'].values())
            for sym,count in r['typed_relocations'].items():assert len(re.findall(r'R_X86_64_PLT32[^\n]*\b'+re.escape(sym)+r'\b',rel))==count
            paths.append(o)
        objects.append(paths);so=d/'bundle.so';run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*paths]);cold.append(so)
    assert all(x.read_bytes()==y.read_bytes() for x,y in zip(*objects)) and cold[0].read_bytes()==cold[1].read_bytes()
    rev=b/'reverse.so';run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',rev,*reversed(objects[0])])
    libs=[C.CDLL(str(x)) for x in cold+[rev]]
    def get(l,n):
        f=getattr(l,n);f.argtypes=[C.c_void_p,C.c_size_t]*3;f.restype=C.c_uint64;return f
    entries={bits:[get(l,n) for l in libs] for bits,n in zip((64,32),m['entries'])}
    sys.path.insert(0,str(bundle/'peer/tests'));import test_linux_loadavg_fields_ilp32_values_v1_native as fieldpeer
    import test_linux_loadavg_math_ilp32_values_v1_native as mathpeer
    linux=bundle/'linux';mathc=mathpeer.original(linux);fieldc=fieldpeer.original(linux)
    # Keep the exact original function definitions. Only the width assertion and
    # a supplied-value caller differ between the ILP32 and LP64 reference builds.
    refs=[];fmts=[]
    for o,san in [('O0',False),('O2',False),('O1',True)]:
        flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if san else []
        mc=b/('math64-'+o+'.c');ms=b/('math64-'+o+'.so');mc.write_text(mathc.replace('sizeof(unsigned long)==4','sizeof(unsigned long)==8')+'\nvoid expose(const unsigned long*x,unsigned long*out){values(x,out);}\n');run(['gcc','-shared','-fPIC','-fwrapv','-'+o,*flags,mc,'-o',ms]);mf=C.CDLL(str(ms)).expose;mf.argtypes=[C.POINTER(C.c_ulong)]*2;mf.restype=None
        fc=b/('fields64-'+o+'.c');fs=b/('fields64-'+o+'.so');fc.write_text(fieldc.replace('sizeof(unsigned long)==4','sizeof(unsigned long)==8')+'\nvoid expose(const unsigned long*x,unsigned long*out){fields(x,out);}\n');run(['gcc','-shared','-fPIC','-fwrapv','-'+o,*flags,fc,'-o',fs]);ff=C.CDLL(str(fs)).expose;ff.argtypes=[C.POINTER(C.c_ulong)]*2;ff.restype=None;refs.append((mf,ff))
        fp=b/('format-'+o+'.c');fl=b/('format-'+o+'.so');fp.write_bytes(b'#include <stdio.h>\n_Static_assert(sizeof(long)==8,"LP64");\nint format(const unsigned long*v,unsigned int u,int s,char*out){return snprintf(out,96,"'+FMT+b'",v[0],v[1],v[2],v[3],v[4],v[5],u,s);}\n');run(['gcc','-shared','-fPIC','-Wall','-Wextra','-Werror','-'+o,*flags,fp,'-o',fl]);fmt=C.CDLL(str(fl)).format;fmt.argtypes=[C.POINTER(C.c_ulong),C.c_uint,C.c_int,C.c_void_p];fmt.restype=C.c_int;fmts.append(fmt)
    assert (linux/'fs/proc/loadavg.c').read_bytes().count(b'"'+FMT+b' %d\\n"')==1
    def fields(v,bits):
        mask=(1<<bits)-1;return tuple(z for t in v for z in (((t+10)&mask)>>11,((((t+10)&mask)&2047)*100)>>11))
    def callref(f,x):
        out=(C.c_ulong*6)();f((C.c_ulong*len(x))(*x),out);return tuple(out)
    def renderref(f,w,u,s):
        out=C.create_string_buffer(96);n=f((C.c_ulong*6)(*w),u,s,out);assert n<=94;return out.raw[:n]
    def native(f,raw,scratch_len,il=None,sl=None,ol=95,skew=0):
        off=17+skew;i=C.create_string_buffer(b'\x81'*off+raw+b'\x61'*40);w=C.create_string_buffer(b'\x71'*off+b'\xa5'*(scratch_len+40)+b'\x61'*20);o=C.create_string_buffer(b'\xa5'*(off+120));i0,w0,o0=bytes(i),bytes(w),bytes(o)
        n=f(C.addressof(i)+off,len(raw) if il is None else il,C.addressof(w)+off,scratch_len if sl is None else sl,C.addressof(o)+off,ol);x,z=bytes(w),bytes(o)
        assert bytes(i)==i0 and x[:off]==w0[:off] and x[off+scratch_len:]==w0[off+scratch_len:] and z[:off]==o0[:off]
        if n==ERR:assert x==w0 and z==o0;return n,None,None
        assert n<=94 and z[off+n:]==o0[off+n:];return n,z[off:off+n],x[off:off+scratch_len]
    rng=random.Random(0x7720);digest=hashlib.sha256();case_counts={};guards=0;i386_math=[];i386_fields=[]
    for bits in (32,64):
        M=(1<<bits)-1;code='I' if bits==32 else 'Q';scratch_len=148 if bits==32 else 92
        for mode in (0,1):
            key=f'{bits}-'+('one' if mode==0 else 'accelerated');case_counts[key]=0
            inputs=[(v,v,v,v) for v in (0,1,9,10,2047,2048,M-10,M-9,M-1,M)]+[(0,2048,M,v) for v in (0,1,2048,M)]+[tuple(rng.randrange(1<<bits) for _ in range(4)) for _ in range(114)]
            for j,x in enumerate(inputs):
                n=0 if mode==0 else (0,1,MASK32)[j%3] if j<30 else rng.randrange(1<<32)
                req=[(x[i],e,x[3],n,11) for i,e in enumerate((1884,2014,2037))]
                mr=[mathpeer.model(r,bits) for r in req];vals=tuple(v[2+mode] for v in mr);w=fields(vals,bits)
                if bits==32:
                    assert all(mathpeer.model(r)==v for r,v in zip(req,mr)) and fieldpeer.model(vals)==w;i386_math.extend(req);i386_fields.append(vals)
                else:
                    for mf,ff in refs:assert all(callref(mf,r)==v for r,v in zip(req,mr)) and callref(ff,vals)==w
                u=MASK32 if j%3==0 else rng.randrange(1<<32);sg=-(1<<31) if j%5==0 else rng.randrange(-(1<<31),1<<31)
                raw=struct.pack('<'+code*(4+mode)+'Ii',*(x if mode==0 else x+(n,)),u,sg)
                want=(' '.join(f'{w[i]}.{w[i+1]:02d}' for i in (0,2,4))+f' {u}/{sg}').encode();assert all(renderref(f,w,u,sg)==want for f in fmts)
                sr=struct.pack('<6QIi',*w,u,sg)+b' \0/\0'
                scratch=(struct.pack('<3IIi',*vals,u,sg)+struct.pack('<6I',*w)+sr+struct.pack('<5I',*req[-1])+struct.pack('<6I',*mr[-1])) if bits==32 else struct.pack('<3QIi',*vals,u,sg)+sr
                assert len(scratch)==scratch_len and all(native(f,raw,scratch_len,skew=j%8)==(len(want),want,scratch) for f in entries[bits]);case_counts[key]+=1;digest.update(raw+scratch+want)
            for il,sl,ol in ((len(raw)-1,scratch_len,95),(len(raw)+1,scratch_len,95),(len(raw),scratch_len-1,95),(len(raw),scratch_len+1,95),(len(raw),scratch_len,94),(len(raw),scratch_len,96)):
                assert all(native(f,raw,scratch_len,il,sl,ol)==(ERR,None,None) for f in entries[bits]);guards+=1
            if bits==64 and mode==1:
                wrong=struct.pack('<5QIi',0,0,0,0,MASK32+1,0,0);assert all(native(f,wrong,scratch_len)==(ERR,None,None) for f in entries[bits]);guards+=1
    original_i386={}
    for label,peer,rs in [('math',mathpeer,i386_math),('fields',fieldpeer,i386_fields)]:
        original_i386[label]={}
        for tag,opt,negative in [('O0','O0',False),('O2','O2',False),('negative','O2',True)]:
            cp=b/f'i386-{label}-{tag}.c';elf=b/f'i386-{label}-{tag}.elf';cp.write_text(peer.cprog(peer.original(linux),rs,negative));run(['gcc','-m32','-'+opt,'-ffreestanding','-fno-builtin','-fno-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start',cp,'-o',elf]);header=run(['readelf','-Wh',elf]);assert b'ELF32' in header and b'Intel 80386' in header
            rc=subprocess.run([str(qemu),str(elf)]).returncode;assert rc==(2 if negative else 0);original_i386[label][tag]={'source_sha256':sha(cp.read_bytes()),'elf_sha256':sha(elf.read_bytes()),'rc':rc}
    missing=[]
    for name,symbol in [('linux_loadavg_math_ilp32_values_v1','native_linux_loadavg_math_ilp32_values_v1'),('linux_sched_supplied_loadavg_count_raw_v1','native_linux_sched_supplied_loadavg_count_raw_v1'),('linux_seq_decimal_append_link_v2','native_linux_seq_put_decimal_ll_v1')]:
        proc=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),*[str(x) for x in objects[0] if x.stem!=name]],capture_output=True);assert proc.returncode and symbol in proc.stderr.decode();missing.append(name)
    result=dict(status='PASS',manifest_sha256=sha(MANIFEST.read_bytes()),source_paths_verified=len(rows),native_objects=len(mods),typed_relocations=sum(sum(r['typed_relocations'].values()) for r in mods),cold_same_order_link_sha256=sha(cold[0].read_bytes()),reverse_order_link_sha256=sha(rev.read_bytes()),cold_objects_and_images_identical=True,reverse_order_semantics_pass=True,case_counts=case_counts,comparison_cases=sum(case_counts.values()),original_i386_math_rows=len(i386_math),original_i386_field_rows=len(i386_fields),original_i386_elf=original_i386,shape_domain_refusals=guards,missing_provider_refusals=missing,changed_blob_rejected=True,transcript_sha256=digest.hexdigest(),compiler_sha256=m['compiler_sha256'],qemu_i386_sha256=m['qemu_i386_sha256'],physical_i386_hia='HOLD (actual i386 original C only; HIA x86-64)',live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps(result,sort_keys=True))
if __name__=='__main__':main()
