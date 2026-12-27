#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""MIPS N64 BE original kernel compat copied statfs values."""
import argparse,ctypes as C,gzip,hashlib as H,json,os,pathlib as P,random,re,struct,subprocess as S,sys
import test_linux_abi_values_linked_v1_native as core
import test_linux_sparc64_time_be_values_v1_native as native
ROOT=core.ROOT;sys.path.insert(0,str(ROOT/'tools'))
import author_linux_mips64be_compat_statfs_values_v1 as author

LOCK=ROOT/'compatibility/linux-mips64be-compat-statfs-values-v1-source-lock.json';iv=lambda p:core.ident(p.read_bytes())
U32=(1<<32)-1;U64=(1<<64)-1;OVER=U64-74;ERR=U64-21
def guard(d,q):
    s=os.statvfs(d)
    if s.f_bavail*s.f_frsize<5.3*1024**3 or s.f_favail<70000:raise ValueError('shared resource guard')
    if sum(p.stat().st_size for p in d.rglob('*') if p.is_file())+q.stat().st_size>15*1024**2:raise ValueError('small independent target budget')
def model(m,b):
    t,bs,bl,bf,ba,fi,ff,f0,f1,nl,fr,fl,*_=struct.unpack('>7Q2I7Q',b);tr=lambda v:v&U32
    if any(x>U32 for x in (bs,fr)) or (not m and (any(x>U32 for x in (bl,bf,ba)) or any(x>U32 and x!=U64 for x in (fi,ff)))):return OVER,b'\xa7'*(96 if m else 68)
    if m:return 0,struct.pack('>3I4x5Q4I24x',tr(t),tr(bs),tr(fr),bl,bf,fi,ff,ba,f0,f1,tr(nl),tr(fl))
    return 0,struct.pack('>12I20x',*map(tr,(t,bs,fr,bl,bf,fi,ff,ba,f0,f1,nl,fl)))
def original(linux):
    from test_linux_mips64el_compat_statfs_values_v1_native import code
    return code(linux).replace('#ifndef __MIPSEL__','#ifndef __MIPSEB__').replace('not little endian','not big endian')
def fixture(rows,m,negative):
    out=bytearray();changed=False
    for b in rows:
        rc,v=model(m,b);v=bytearray(v)
        if negative and rc==0 and not changed:v[0]^=1;changed=True
        out+=struct.pack('>i',-75 if rc else 0)+b+bytes(v).ljust(96,b'\0')
    assert changed==negative and len(out)==220*len(rows)
    return bytes(out)
def cprog(c,count,m):
    return c+''' 
struct row{int rc;unsigned char in[120],out[96];};
_Static_assert(sizeof(struct row)==220&&__builtin_offsetof(struct row,in)==4&&__builtin_offsetof(struct row,out)==124,"actual fixture row layout");
extern const struct row hepta_rows[];
static int evaluate(void){for(unsigned i=0;i<ROW_COUNT;i++){const struct row*r=&hepta_rows[i];struct kstatfs st;copied(&st,r->in,120);unsigned char out[104];for(unsigned j=0;j<104;j++)out[j]=0xa7;int rc=FN((void*)out,&st);if(rc!=r->rc)return 1;for(unsigned j=0;j<104;j++)if(out[j]!=(rc||j>=OUT_SIZE?0xa7:r->out[j]))return 2;}return 0;}
void _start(void){int result=evaluate();register long v0 __asm__("$2")=5058;register long a0 __asm__("$4")=result;__asm__ volatile("syscall"::"r"(v0),"r"(a0):"memory");__builtin_unreachable();}
'''.replace('FN','put_compat_statfs64' if m else 'put_compat_statfs').replace('OUT_SIZE','96' if m else '68').replace('ROW_COUNT',str(count))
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
    for x in ('linux-root','build','compiler','mips-root','qemu-mips64','joint-a','joint-b'):p.add_argument('--'+x,type=P.Path,required=True)
    p.add_argument('--mode',type=int,choices=(0,1),required=True)
    a=p.parse_args();d=a.build.resolve();d.mkdir();q=a.qemu_mips64.resolve();g=a.mips_root.resolve();gcc=g/'usr/bin/mips64el-linux-gnuabi64-gcc';c=a.compiler.resolve();guard(d,q)
    l=json.loads(LOCK.read_text())
    assert all(iv(ROOT/p)==x for p,x in l['inputs'].items()) and all(iv(a.linux_root/p)==x for p,x in l['source'].items()) and iv(gcc.resolve())==l['mips_gcc'] and iv(q)==l['qemu']
    core.tool(c,l['compiler_sha256'])
    src=(ROOT/'src/linux_mips64be_compat_statfs_values_v1.hepta').read_bytes();assert src==author.author().encode()
    pairs=[native.native(d/('cold_'+n),c,src,list(author.EXPORTS)) for n in ('a','b')];assert pairs[0][1:3]==pairs[1][1:3]
    prior=[]
    for path in (a.joint_a,a.joint_b):
        assert iv(path)==l['joint_provider'];lib=C.CDLL(str(path.resolve()));fs=[]
        for name in l['old_le_exports']:
            f=getattr(lib,name);f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;fs.append(f)
        prior.append((lib,fs))
    rng=random.Random(642688);edges=(0,1,2**31-1,2**31,U32,U32+1,U64-1,U64,2**63,2**63-1);xs=[bytes(120)]
    for k in range(16):
        for val in edges:
            x=[0]*16;x[k]=val&U32 if k in (7,8) else val;xs.append(struct.pack('>7Q2I7Q',*x))
    for i in range(512):
        x=[rng.getrandbits(32 if k in (7,8) or (i%2 and k in (1,2,3,4,5,6,10)) else 64) for k in range(16)]
        xs.append(struct.pack('>7Q2I7Q',*x))
    digest=H.sha256();guards=0;over=[0,0];old_differences=[0,0]
    for m in (a.mode,):
        n=(68,96)[m]
        for b in xs:
            want=model(m,b);digest.update(struct.pack('<Q',want[0])+want[1]);over[m]+=bool(want[0])
            for pair,(_,old) in zip(pairs,prior):
                assert native.invoke(pair[0][author.EXPORTS[m]],b,n)==want
                assert native.invoke(old[m],b,n)==native.invoke(prior[0][1][m],b,n)
            old_differences[m]+=int(native.invoke(prior[0][1][m],b,n)!=want)
        for pair in pairs:
            for il,ol in ((0,n),(119,n),(121,n),(120,0),(120,n-1),(120,n+1)):
                assert native.invoke(pair[0][author.EXPORTS[m]],xs[0],n,il,ol)[0]==ERR;guards+=1
    assert old_differences[a.mode]>0
    # Sequential per-mode evidence: exact source/object/ELF gzip readback prior
    # to releasing only our generated raw duplicate. Never relax budget.
    def archive(p):
        b=p.read_bytes();dest=p.with_name(p.name+'.gz');z=gzip.compress(b,compresslevel=6,mtime=0);dest.write_bytes(z)
        assert gzip.decompress(dest.read_bytes())==b;guard(d,q);p.unlink();return iv(dest)
    code=original(a.linux_root);refs={};env=dict(os.environ,PATH=str(g/'usr/bin')+':'+os.environ['PATH'],LD_LIBRARY_PATH=str(g/'usr/lib/x86_64-linux-gnu'))
    flags=['-EB','-mabi=64','-march=mips64r2','-fno-pic','-mno-abicalls','-ffreestanding','-fno-builtin','-fno-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start','-nostdinc']
    fixtures={}
    for m in (a.mode,):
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
                h=core.run(['readelf','-Wh',exe]);assert b'ELF64' in h and b'MIPS' in h and b'big endian' in h and b'mips64r2' in h
                rc=S.run([str(q),str(exe)]).returncode;assert rc==(2 if bad else 0),rc;guard(d,q)
                refs[name]={'source':iv(cpath),'elf':iv(exe),'object':iv(obj),'rc':rc,'object_archive':archive(obj),'elf_archive':archive(exe),'fixture':label}
                guard(d,q)
            fixtures[label]['data_object_archive']=archive(data_obj)
        fixtures[f'm{m}_source_archive']=archive(cpath)
    muts={}
    def edge(off,n,v):b=bytearray(120);b[off:off+n]=v.to_bytes(n,'big');return bytes(b)
    for label,mode,old,new,b in (
     ('wrong_low_half_narrow',0,'inp3:usize = const() {"value":7}','inp3:usize = const() {"value":3}',edge(0,8,1)),
     ('wrong_low_half_wide',1,'inp3:usize = const() {"value":7}','inp3:usize = const() {"value":3}',edge(0,8,1)),
     ('wrong_high_guard',1,'valid0:bool = compare.le(v0,cap)','valid0:bool = compare.eq(v0,v0)',edge(8,8,U32+1)),
     ('wrong_sentinel',0,'sentinel:bool = compare.eq(x,inf)','sentinel:bool = compare.eq(x,cap)',edge(40,8,U64))):
        if mode!=a.mode:continue
        name=author.EXPORTS[mode];start=src.index(('fn '+name+'(').encode()) if label!='wrong_sentinel' else 0;part=src[start:];assert old.encode() in part;mut=src[:start]+part.replace(old.encode(),new.encode(),1);fs,o,*_=native.native(d/label,c,mut,list(author.EXPORTS));assert native.invoke(fs[name],b,96 if mode else 68)!=model(mode,b);muts[label]=o;guard(d,q)
    r={'status':'PASS','new_hia_exports':2,'source_lock':iv(LOCK),'object':pairs[0][1],'provider':pairs[0][2],'existing_joint_provider':l['joint_provider'],'old_le_differences':old_differences,'cases_per_provider':len(xs),'mode':a.mode,'single_stage_combined_budget':'HOLD','overflow_no_write_per_provider_by_mode':over,'guards':guards,'originals':refs,'fixture_objects':fixtures,'mutants':muts,'transcript_sha256':digest.hexdigest(),'scope':'anonymous supplied copied original N64 kernel compat statfs values only; no actual filesystem/identity/permissions/user address/syscall; N32 user wire not kernel','physical_mips64be_compat_hia':'HOLD'}
    (d/'receipt.json').write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');guard(d,q);print(json.dumps({'cases':len(xs),'overflow':over,'guards':guards,'old_le_differences':old_differences}))
if __name__=='__main__':main()
