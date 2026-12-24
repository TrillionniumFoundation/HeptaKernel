#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Opt-in offline replay from exact remote ordinary numerical source bundle; no kernel runtime."""
import argparse,ctypes as C,hashlib,json,random,re,struct,subprocess,sys
from pathlib import Path
sys.dont_write_bytecode=True
MANIFEST=Path(__file__).resolve().parents[1]/'compatibility/native-linux-sched-supplied-category-summary-optin-v1.json'
MASK32=(1<<32)-1;MASK64=(1<<64)-1;ERR=(1<<64)-22
def sha(v):return hashlib.sha256(v).hexdigest()
def blob(v):return hashlib.sha1(('blob %d\0'%len(v)).encode()+v).hexdigest()
def run(cmd,**kw):return subprocess.run([str(x) for x in cmd],check=True,capture_output=True,**kw).stdout
def verify_bytes(r,d):
    assert (len(d),sha(d),blob(d))==(r['bytes'],r['sha256'],r['git_blob'])
def main():
    p=argparse.ArgumentParser();p.add_argument('--bundle',type=Path,required=True);p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);a=p.parse_args()
    bundle=a.bundle.resolve();b=a.build.resolve();co=a.compiler.resolve();m=json.loads(MANIFEST.read_text());assert m['deployment'] is False
    assert sha(co.read_bytes())==m['compiler_sha256']
    assert b!=bundle and bundle not in b.parents;b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir())
    rows=m['rows'];assert len(rows)==15 and len({r['bundle_path'] for r in rows})==15
    assert {str(x.relative_to(bundle)) for x in bundle.rglob('*') if x.is_file()}=={r['bundle_path'] for r in rows}
    for r in rows:verify_bytes(r,(bundle/r['bundle_path']).read_bytes())
    try:verify_bytes(rows[0],(bundle/rows[0]['bundle_path']).read_bytes()+b'\n')
    except AssertionError:pass
    else:raise AssertionError('changed blob accepted')
    mods=[r for r in rows if r['kind']=='hia'];assert len(mods)==8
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
    def get(l,n,nviews):
        f=getattr(l,n);f.argtypes=[C.c_void_p,C.c_size_t]*nviews;f.restype=C.c_uint64;return f
    fs=[get(l,m['entries'][0],3) for l in libs];gs=[get(l,m['entries'][1],2) for l in libs]
    linux=bundle/'linux'
    text=lambda p:(linux/p).read_text()
    vs=text('lib/vsprintf.c');dv=text('include/asm-generic/div64.h')
    a0=vs.index('static const u16 decpair[100]');a1=vs.index('#elif BITS_PER_LONG == 32',a0);digits=vs[a0:a1]+'\n#endif\n'
    def get_c(s,signature):
        a=s.index(signature);return s[a:s.index('\n}',a)+2]+'\n'
    d0=dv.index('# define do_div(n,base)');divmacro=dv[d0:dv.index('\n\n#elif',d0)]
    seq=text('fs/seq_file.c');head=text('include/linux/seq_file.h');st=text('lib/string.c')
    prefix=head[head.index('struct seq_file {'):head.index('\tsize_t pad_until;')]+'};\n'
    defs=[get_c(seq,'static void seq_set_overflow('),get_c(seq,'int seq_write('),get_c(seq,'void seq_putc('),get_c(seq,'void __seq_puts('),get_c(head,'static __always_inline void seq_puts('),get_c(seq,'void seq_put_decimal_ull_width('),get_c(seq,'void seq_put_decimal_ull('),get_c(seq,'void seq_put_decimal_ll(')]
    mm=re.search(r'^(?:static |__visible )?(?:size_t |int |void \*)memcpy\([^\n]*\)\n\{',st,re.M);assert mm
    memcpy=st[mm.start():st.index('\n}',mm.start())+2]
    mi=text('fs/proc/meminfo.c');show=get_c(mi,'static void show_val_kb(')
    page=re.search(r'^#define PAGE_SHIFT[^\n]*CONFIG_PAGE_SHIFT[^\n]*',text('include/vdso/page.h'),re.M).group()
    st0=mi.index('\tshow_val_kb(m, "Active:');st1=mi.index('\tshow_val_kb(m, "Unevictable:',st0);statements=mi[st0:st1];assert statements.count('show_val_kb')==6
    labels4=tuple(x.encode() for x in ('Active(anon):   ','Inactive(anon): ','Active(file):   ','Inactive(file): '));labels5=tuple(x.encode() for x in ('Active:         ','Inactive:       ','LowTotal:       ','LowFree:        ','Slab:           '));labels6=labels5[:2]+labels4;suffix=b' kB\n'
    for l in set(labels4+labels5+labels6):assert mi.count('show_val_kb(m, "'+l.decode()+'"')==1
    def lit(labels):return b''.join(x+b'\0' for x in labels)+suffix
    cbase='''#include <stdint.h>
#define BITS_PER_LONG 64
#define BITS_PER_LONG_LONG 64
#define __aligned(x) __attribute__((aligned(x)))
#define __force
#define cpu_to_le16(x) ((uint16_t)(x))
#define noinline_for_stack __attribute__((noinline))
typedef uint16_t u16;
typedef uint64_t u64;
'''+divmacro+'\n'+digits+'\n'+get_c(vs,'int num_to_str(')+'''
#include <stddef.h>
#define memcpy original_memcpy
#define strlen original_strlen
#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif
'''+prefix+'\n'+get_c(st,'size_t strlen(')+memcpy+'\n'+'\n'.join(defs)+'\n'+page+'\n'+show+'''
enum { LRU_ACTIVE_ANON,LRU_INACTIVE_ANON,LRU_ACTIVE_FILE,LRU_INACTIVE_FILE };
void fields(struct seq_file*m,const uint64_t*pages){
'''+statements+'''}
void display(struct seq_file*m,const uint64_t*v,const char*const*labels,unsigned count){
 for(unsigned i=0;i<count;i++){
  seq_put_decimal_ull_width(m,labels[i],v[i],8);
  seq_write(m," kB\\n",4);
 }
}
'''
    class State(C.Structure):_fields_=[('buf',C.c_void_p),('size',C.c_uint64),('from_',C.c_uint64),('count',C.c_uint64)]
    refs={}
    for profile in (12,14,16):
        refs[profile]=[];cp=b/f'original-{profile}.c';cp.write_text(cbase)
        for tag,san in [('O0',False),('O2',False),('O1',True)]:
            so=b/f'original-{profile}-{tag}.so';run(['gcc','-shared','-fPIC','-fwrapv','-fno-builtin','-fno-strict-aliasing','-'+tag,f'-DCONFIG_PAGE_SHIFT={profile}',*(['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if san else []),cp,'-o',so]);lib=C.CDLL(str(so));f=lib.fields;f.argtypes=[C.POINTER(State),C.POINTER(C.c_uint64)];f.restype=None
            g=lib.display;g.argtypes=[C.POINTER(State),C.POINTER(C.c_uint64),C.POINTER(C.c_char_p),C.c_uint];g.restype=None;refs[profile].append((f,g))
    def model(vals,labels,cap):
        buf=bytearray(b'\x91'*cap);pos=0
        for label,num in zip(labels,vals):
            if pos+2>=cap:pos=cap;continue
            if pos+len(label)>=cap:pos=cap;continue
            buf[pos:pos+len(label)]=label;pos+=len(label)
            if pos+8>=cap:pos=cap;continue
            raw=str(num).encode();v=b' '*max(0,8-len(raw))+raw
            if pos+len(v)>cap:pos=cap;continue
            buf[pos:pos+len(v)]=v;pos+=len(v)
            if pos+4>=cap:pos=cap;continue
            buf[pos:pos+4]=suffix;pos+=4
        return pos,bytes(buf)
    def orig(f,vals,cap,labels=None):
        off=17;b=C.create_string_buffer(b'\x81'*off+b'\x91'*cap+b'\x61'*20);old=bytes(b);s=State(C.addressof(b)+off,cap,0,0);v=(C.c_uint64*len(vals))(*vals)
        if labels is None:f(C.byref(s),v)
        else:f(C.byref(s),v,(C.c_char_p*len(labels))(*labels),len(labels))
        x=bytes(b);assert x[:off]==old[:off] and x[off+cap:]==old[off+cap:];return s.count,x[off:off+cap]
    def native(f,raw,cap,scratch_len=None,il=None,sl=None,skew=0):
        off=17+skew;i=C.create_string_buffer(b'\x81'*off+raw+b'\x61'*40);o=C.create_string_buffer(b'\x71'*off+b'\x91'*cap+b'\x61'*20);i0,o0=bytes(i),bytes(o)
        if scratch_len is None:n=f(C.addressof(i)+off,len(raw) if il is None else il,C.addressof(o)+off,cap)
        else:
            w=C.create_string_buffer(b'\x71'*off+b'\xa5'*(scratch_len+40)+b'\x61'*20);w0=bytes(w);n=f(C.addressof(i)+off,len(raw) if il is None else il,C.addressof(w)+off,scratch_len if sl is None else sl,C.addressof(o)+off,cap);z=bytes(w)
            assert z[:off]==w0[:off] and z[off+scratch_len:]==w0[off+scratch_len:]
            if n==ERR:assert z==w0
        x=bytes(o);assert bytes(i)==i0 and x[:off]==o0[:off] and x[off+cap:]==o0[off+cap:]
        if n==ERR:assert x==o0;return (n,None) if scratch_len is None else (n,None,None)
        assert n<=cap;return (n,x[off:off+cap]) if scratch_len is None else (n,x[off:off+cap],z[off:off+scratch_len])
    rng=random.Random(0x7731);digest=hashlib.sha256();raw_count=direct_count=guards=0
    for profile in (12,14,16):
        rows=[(v,v,v,v) for v in (0,1,9,10,MASK64-1,MASK64)]+[tuple(rng.randrange(1<<64) for _ in range(4)) for _ in range(58)]
        for j,row in enumerate(rows):
            vals=tuple((v<<(profile-10))&MASK64 for v in ((row[0]+row[2])&MASK64,(row[1]+row[3])&MASK64,*row))
            assert vals[0]==(vals[2]+vals[4])&MASK64 and vals[1]==(vals[3]+vals[5])&MASK64
            raw=struct.pack('<5Q',*row,profile);scratch=struct.pack('<6Q',*vals)+lit(labels6)
            total=sum(20+max(8,len(str(v))) for v in vals)
            for cap in (0,28,total,total+1):
                want=model(vals,labels6,cap);assert all(orig(f,row,cap)==want for f,g in refs[profile]) and all(native(f,raw,cap,154,skew=j%8)==(*want,scratch) for f in fs);raw_count+=1;digest.update(scratch+want[1])
    for labels in (labels4,labels5,labels6):
        rows=[(0,)*len(labels),(MASK64,)*len(labels)]+[tuple(rng.randrange(1<<64) for _ in labels) for _ in range(62)]
        for j,vals in enumerate(rows):
            raw=struct.pack('<'+'Q'*len(vals),*vals)+lit(labels);total=sum(20+max(8,len(str(v))) for v in vals)
            for cap in (0,28,total,total+1):
                want=model(vals,labels,cap);assert all(orig(g,vals,cap,labels)==want for f,g in refs[12]) and all(native(g,raw,cap,skew=j%8)==want for g in gs);direct_count+=1;digest.update(raw+want[1])
        base=struct.pack('<'+'Q'*len(labels),*([0]*len(labels)));literal=lit(labels)
        for j in range(len(literal)):
            v=bytearray(literal);v[j]^=1;assert all(native(g,base+v,259)==(ERR,None) for g in gs);guards+=1
    for p in (0,10,11,13,15,17,MASK64):
        raw=struct.pack('<5Q',0,0,0,0,p);assert all(native(f,raw,259,154)==(ERR,None,None) for f in fs);guards+=1
    raw=struct.pack('<5Q',0,0,0,0,12)
    for il,sl,cap in ((39,154,259),(41,154,259),(40,153,259),(40,155,259),(40,154,65537)):
        assert all(native(f,raw,cap,154,il,sl)==(ERR,None,None) for f in fs);guards+=1
    missing=[]
    for name,symbol in [('linux_meminfo_display_values_v1','native_linux_meminfo_pages_kib_value_v1'),('linux_sched_meminfo_decimal_lines_v4','native_linux_sched_meminfo_decimal_lines_v4'),('linux_seq_decimal_append_link_v2','native_linux_seq_put_decimal_ull_width_v1')]:
        proc=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),*[str(x) for x in objects[0] if x.stem!=name]],capture_output=True);assert proc.returncode and symbol in proc.stderr.decode();missing.append(name)
    result=dict(status='PASS',manifest_sha256=sha(MANIFEST.read_bytes()),source_paths_verified=len(m['rows']),native_objects=len(mods),typed_relocations=sum(sum(r['typed_relocations'].values()) for r in mods),cold_same_order_link_sha256=sha(cold[0].read_bytes()),reverse_order_link_sha256=sha(rev.read_bytes()),cold_objects_and_images_identical=True,reverse_order_semantics_pass=True,raw_summary_comparisons=raw_count,direct_label_comparisons=direct_count,comparison_cases=raw_count+direct_count,original_c_source_sha256=sha(cbase.encode()),original_c_profiles=['12/14/16','O0/O2/UBSan'],shape_domain_literal_refusals=guards,missing_provider_refusals=missing,changed_blob_rejected=True,transcript_sha256=digest.hexdigest(),compiler_sha256=m['compiler_sha256'],live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps(result,sort_keys=True))
if __name__=='__main__':main()
