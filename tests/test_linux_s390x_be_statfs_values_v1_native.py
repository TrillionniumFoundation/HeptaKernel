#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""S390x raw BE120 to native88 actual copied statfs values."""
import argparse,ctypes as C,gzip,hashlib as H,json,os,pathlib as P,random,re,struct,subprocess as S,sys
import test_linux_abi_values_linked_v1_native as core
import test_linux_sparc64_time_be_values_v1_native as native
ROOT=core.ROOT;sys.path.insert(0,str(ROOT/'tools'))
import author_linux_s390x_be_statfs_values_v1 as author

LOCK=ROOT/'compatibility/linux-s390x-be-statfs-values-v1-source-lock.json';iv=lambda p:core.ident(p.read_bytes())
U32=(1<<32)-1;U64=(1<<64)-1;OVER=U64-74;ERR=U64-21
def guard(d,q):
    s=os.statvfs(d)
    if s.f_bavail*s.f_frsize<5.3*1024**3 or s.f_favail<70000:raise ValueError('shared resource guard')
    if sum(p.stat().st_size for p in d.rglob('*') if p.is_file())+q.stat().st_size>15*1024**2:raise ValueError('small independent target budget')
def model(m,b):
 t,bs,bl,bf,ba,fi,ff,f0,f1,nl,fr,fl,*_=struct.unpack('>7Q2I7Q',b);tr=lambda x:x&U32
 return 0,struct.pack('>2I5Q5I20x',tr(t),tr(bs),bl,bf,ba,fi,ff,f0,f1,tr(nl),tr(fr),tr(fl))
def original(linux):
 from test_linux_cross_statfs_values_v1_native import original as source
 return source(linux,'s390')+"\n_Static_assert(sizeof(long)==8 && __BYTE_ORDER__==__ORDER_BIG_ENDIAN__ && sizeof(struct kstatfs)==120 && sizeof(struct statfs)==88 && sizeof(struct statfs64)==88,\"s390x exact\");\n_Static_assert(__builtin_offsetof(struct kstatfs,f_fsid)==56 && __builtin_offsetof(struct statfs,f_fsid)==48 && __builtin_offsetof(struct statfs,f_spare)==68,\"s390x offsets\");\n"
def fixture(rows,m,negative):
    out=bytearray();changed=False
    for b in rows:
        rc,v=model(m,b);v=bytearray(v)
        if negative and rc==0 and not changed:v[0]^=1;changed=True
        out+=struct.pack('>i',-75 if rc else 0)+b+bytes(v).ljust(88,b'\0')
    assert changed==negative and len(out)==212*len(rows)
    return bytes(out)
def cprog(c,count,m):
    return c+''' 
struct row{int rc;unsigned char in[120],out[88];};
_Static_assert(sizeof(struct row)==212&&__builtin_offsetof(struct row,in)==4&&__builtin_offsetof(struct row,out)==124,"actual fixture row layout");
extern const struct row hepta_rows[];
static int evaluate(void){for(unsigned i=0;i<ROW_COUNT;i++){const struct row*r=&hepta_rows[i];struct kstatfs st;memcpy(&st,r->in,120);unsigned char out[144];for(unsigned j=0;j<144;j++)out[j]=0xa7;for(int mode=0;mode<2;mode++){for(unsigned j=0;j<144;j++)out[j]=0xa7;int rc=mode?do_statfs64(&st,(void*)out):do_statfs_native(&st,(void*)out);if(rc!=r->rc)return 1;for(unsigned j=0;j<144;j++)if(out[j]!=(rc||j>=OUT_SIZE?0xa7:r->out[j]))return 2;}}return 0;}
void _start(void){int result=evaluate();register long r2 __asm__("2")=result;__asm__ volatile("svc 1"::"r"(r2):"memory");__builtin_unreachable();}
'''.replace('FN','do_statfs64' if m else 'do_statfs_native').replace('OUT_SIZE','88').replace('ROW_COUNT',str(count))
def actual_rodata(raw):
    assert raw[:7]==b'\x7fELF\x02\x02\x01'
    off=struct.unpack_from('>Q',raw,40)[0];ent,n,si=struct.unpack_from('>HHH',raw,58)
    rows=[struct.unpack_from('>IIQQQQIIQQ',raw,off+i*ent) for i in range(n)]
    st=rows[si];names=raw[st[4]:st[4]+st[5]]
    found=[raw[row[4]:row[4]+row[5]] for row in rows if names[row[0]:].split(b'\0',1)[0]==b'.rodata']
    assert len(found)==1
    return found[0]
def main():
    p=argparse.ArgumentParser()
    for x in ('linux-root','build','compiler','s390-root','qemu-s390x','joint-a','joint-b'):p.add_argument('--'+x,type=P.Path,required=True)
    a=p.parse_args();d=a.build.resolve();d.mkdir();q=a.qemu_s390x.resolve();g=a.s390_root.resolve();gcc=g/'usr/bin/s390x-linux-gnu-gcc';c=a.compiler.resolve();guard(d,q)
    l=json.loads(LOCK.read_text())
    assert all(iv(ROOT/p)==x for p,x in l['inputs'].items()) and all(iv(a.linux_root/p)==x for p,x in l['source'].items()) and iv(gcc.resolve())==l['s390_gcc'] and iv(q)==l['qemu']
    core.tool(c,l['compiler_sha256']);src=(ROOT/'src/linux_s390x_be_statfs_values_v1.hepta').read_bytes();assert src==author.author().encode()
    pairs=[native.native(d/('cold_'+n),c,src,list(author.EXPORTS)) for n in ('a','b')];assert pairs[0][1:3]==pairs[1][1:3]
    old=[]
    for path in (a.joint_a,a.joint_b):
        assert iv(path)==l['joint_provider'];lib=C.CDLL(str(path.resolve()));f=getattr(lib,l['existing_normalized_le_export']);f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;old.append((f,lib))
    rng=random.Random(321706);edges=(0,1,2**31-1,2**31,U32,U32+1,U64-1,U64,2**63,2**63-1);xs=[bytes(120)]
    for k in range(16):
        for val in edges:
            a0=[0]*16;a0[k]=val&U32 if k in (7,8) else val;xs.append(struct.pack('>7Q2I7Q',*a0))
    for i in range(512):xs.append(struct.pack('>7Q2I7Q',*(rng.getrandbits(32 if k in (7,8) else 64) for k in range(16))))
    digest=H.sha256();guards=0;over=0;raw_spare_nonzero=0;old_direct_differences=0
    for b in xs:
        want=model(0,b);digest.update(struct.pack('<Q',want[0])+want[1]);le=struct.pack('<7Q2I7Q',*struct.unpack('>7Q2I7Q',b))
        for pair,(f,lib) in zip(pairs,old):
            assert native.invoke(pair[0][author.EXPORTS[0]],b,88)==want and native.invoke(f,le,88)==want
        old_direct_differences+=int(native.invoke(old[0][0],b,88)!=want);raw_spare_nonzero+=int(b[88:]!=bytes(32))
    for pair in pairs:
        for il,ol in ((0,88),(119,88),(121,88),(120,0),(120,87),(120,89)):
            assert native.invoke(pair[0][author.EXPORTS[0]],xs[0],88,il,ol)[0]==ERR;guards+=1
    assert old_direct_differences>0 and raw_spare_nonzero>0
    # Sequential per-mode evidence: exact source/object/ELF gzip readback prior
    # to releasing only our generated raw duplicate. Never relax budget.
    aliases={}
    def archive(p):
        b=p.read_bytes();dest=p.with_name(p.name+'.gz');z=gzip.compress(b,compresslevel=6,mtime=0)
        # Raw native mode0 and mode1 fixtures are byte-identical. Keep one
        # physically retained compressed payload only after byte verification.
        for prior in sorted(d.glob('*.gz')):
            if prior.read_bytes()==z:
                assert gzip.decompress(prior.read_bytes())==b;guard(d,q)
                aliases[dest.name]=prior.name;p.unlink();guard(d,q);return iv(prior)
        dest.write_bytes(z)
        assert gzip.decompress(dest.read_bytes())==b;guard(d,q);p.unlink();return iv(dest)
    code=original(a.linux_root);refs={};env=dict(os.environ,PATH=str(g/'usr/bin')+':'+os.environ['PATH'],LD_LIBRARY_PATH=str(g/'usr/lib/x86_64-linux-gnu'))
    flags=['-m64','-ffreestanding','-fno-builtin','-fno-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start','-nostdinc']
    fixtures={}
    for m in (0,):
        cpath=d/f'm{m}_original.c';cpath.write_text(cprog(code,len(xs),m));guard(d,q)
        for bad in (False,True):
            label=f'm{m}_'+('negative' if bad else 'positive')
            data=d/(label+'.bin');asm=d/(label+'.S');data_obj=d/(label+'_data.o')
            payload=fixture(xs,m,bad);data.write_bytes(payload)
            asm.write_text('.section .rodata,"a",%progbits\n.balign 4\n.global hepta_rows\n.type hepta_rows,%object\nhepta_rows:\n.incbin "'+data.name+'"\n.size hepta_rows,.-hepta_rows\n')
            core.run([gcc,*flags,'-c',asm.name,'-o',data_obj.name],env=env,cwd=d);assert actual_rodata(data_obj.read_bytes())==payload;guard(d,q)
            fixtures[label]={'payload':iv(data),'assembly':iv(asm),'actual_target_data_object':iv(data_obj),'payload_archive':archive(data),'assembly_archive':archive(asm)}
            for opt in (('O2',) if bad else ('O0','O2')):
                name=f'm{m}_'+opt+('_negative' if bad else '');exe=d/name;obj=d/(name+'.o')
                core.run([gcc,'-'+opt,*flags,'-c',cpath.name,'-o',obj.name],env=env,cwd=d)
                core.run([gcc,*flags,obj.name,data_obj.name,'-o',exe.name],env=env,cwd=d)
                h=core.run(['readelf','-Wh',exe]);assert b'ELF64' in h and b'IBM S/390' in h and b'big endian' in h
                rc=S.run([str(q),str(exe)]).returncode;assert rc==(2 if bad else 0),rc;guard(d,q)
                refs[name]={'source':iv(cpath),'elf':iv(exe),'object':iv(obj),'rc':rc,'object_archive':archive(obj),'elf_archive':archive(exe),'fixture':label}
                guard(d,q)
            fixtures[label]['data_object_archive']=archive(data_obj)
        fixtures[f'm{m}_source_archive']=archive(cpath)
    muts={}
    def edge(off,n,v):b=bytearray(120);b[off:off+n]=v.to_bytes(n,'big');return bytes(b)
    for label,oldstr,newstr,b in (
     ('wrong_low_half','inp3:usize = const() {"value":7}','inp3:usize = const() {"value":3}',edge(0,8,1)),
     ('wrong_fsid_order','inp48:usize = const() {"value":56}','inp48:usize = const() {"value":60}',edge(56,4,0x12345678)),
     ('wrong_spare_zero','empty:u8 = const() {"value":0}','empty:u8 = const() {"value":1}',bytes(120))):
        assert oldstr.encode() in src;mut=src.replace(oldstr.encode(),newstr.encode(),1);fs,o,*_=native.native(d/label,c,mut,list(author.EXPORTS));assert native.invoke(fs[author.EXPORTS[0]],b,88)!=model(0,b);muts[label]=o;guard(d,q)
    r={'status':'PASS','new_hia_exports':1,'source_lock':iv(LOCK),'object':pairs[0][1],'provider':pairs[0][2],'existing_normalized_le_export':l['existing_normalized_le_export'],'existing_joint_provider':l['joint_provider'],'old_adapted_le_agrees':len(xs),'old_direct_be_differences':old_direct_differences,'raw_spare_input_nonzero':raw_spare_nonzero,'cases_per_provider':len(xs),'original_c_modes_per_row':2,'overflow_no_write_per_provider':over,'guards':guards,'originals':refs,'fixture_objects':fixtures,'exact_archive_aliases':aliases,'mutants':muts,'transcript_sha256':digest.hexdigest(),'scope':'anonymous supplied copied native statfs numeric bytes only, original local stub; no actual filesystem/identity/permissions/user address/system call','physical_s390x_be_hia':'HOLD'}
    (d/'receipt.json').write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');guard(d,q);print(json.dumps({'cases':len(xs),'overflow':over,'guards':guards,'old_direct_be_differences':old_direct_differences}))
if __name__=='__main__':main()
