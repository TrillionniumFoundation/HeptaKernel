#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Observe native stage bytes, then link and replay independent compat stage."""
import argparse, ctypes as C, hashlib as H, json, pathlib as P, random, struct
from test_linux_compat_sysinfo_v1_native import (ROOT, U32,U64,ERR,run,original,cref,make,model,ident,load)
from author_linux_sysinfo_stages_v1 import author
from author_linux_compat_sysinfo_v1 import author as combined
def models(raw):
    # Two independently observed result images. Initial padding models original
    # memset before acquisition, not persistent caller-owned hidden fields.
    out=bytearray(raw);out[82:88]=bytes(6);out[108:112]=bytes(4)
    fields=[32,40,48,56,64,72,88,96]
    mem=[struct.unpack_from('<Q',raw,p)[0] for p in fields]
    total=(mem[0]+mem[4])&U64
    valid=total>=mem[0] and total>=mem[4]
    if valid:
      for _ in range(12):
        nxt=(total<<1)&U64
        if nxt<total:valid=False;break
        total=nxt
    if valid:
      for p,v in zip(fields,mem):struct.pack_into('<Q',out,p,(v<<12)&U64)
      struct.pack_into('<I',out,104,1)
    return bytes(out)
def project_model(raw):
    fixed=list(struct.unpack_from('<4Q',raw))
    mem=list(struct.unpack_from('<6Q',raw,32))+list(struct.unpack_from('<2Q',raw,88))
    unit=struct.unpack_from('<I',raw,104)[0];procs=struct.unpack_from('<H',raw,80)[0]
    if unit==1 and (mem[0]>>32 or mem[4]>>32):
      unit=4096;mem=[x>>12 for x in mem]
    return struct.pack('<10IHH3I8x',*[x&U32 for x in fixed+mem[:6]],procs,0,*[x&U32 for x in mem[6:]],unit)
def c_stages(linux,build):
    original(linux,build)
    prior=(build/'oracle.c').read_text()
    fragment=(linux/'kernel/sys.c').read_text()
    i=fragment.index('if (upper_32_bits(s.totalram) || upper_32_bits(s.totalswap))');j=fragment.index('\n\tif (copy_to_user(info, &s_32,',i)
    code=prior+'''
void original_native(const void *raw,void *out) {
    struct sysinfo s;
    memcpy(&s,raw,sizeof(s));
    memset((unsigned char *)&s+82,0,6);
    memset((unsigned char *)&s+108,0,4);
    native_scale(&s);
    memcpy(out,&s,sizeof(s));
}
void original_project(const void *raw,void *out) {
    struct sysinfo s;
    struct compat_sysinfo s_32;
    memcpy(&s,raw,sizeof(s));
    '''+fragment[i:j]+'''
    memcpy(out,&s_32,sizeof(s_32));
}
'''
    src=build/'oracle_stages.c';src.write_text(code);c=[]
    for opt in ('O0','O2'):
      so=build/('stage_ref_'+opt+'.so');run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-fPIC','-shared',src,'-o',so])
      d=C.CDLL(str(so));f=[]
      for name in ('original_native','original_project','original'):
        x=getattr(d,name);x.argtypes=[C.c_void_p,C.c_void_p];x.restype=None;f.append(x)
      c.append(f)
    return c
def cval(f,raw,n):
    i=C.create_string_buffer(raw);o=C.create_string_buffer(n);f(i,o);return bytes(o)
def build_link(build,compiler,source,existing,label):
    objects=[]
    for name,data in [('stages',source),('combined',existing)]:
      obj=build/(label+'_'+name+'.o');obj.write_bytes(run([compiler],input=data,env={'PATH':''}))
      hdr=run(['readelf','-Wh',obj]).decode()
      assert 'REL (Relocatable file)' in hdr and 'Advanced Micro Devices X86-64' in hdr and not run(['nm','-u',obj]).strip()
      objects.append(obj)
    so=build/(label+'.so')
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*objects])
    assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    d=C.CDLL(str(so));fs=[]
    for name in ('native_linux_sysinfo_scale_v1','native_linux_compat_sysinfo_project_v1','native_linux_compat_sysinfo_v1'):
      f=getattr(d,name);f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;fs.append(f)
    return fs,objects,so
def call(f,raw,n,il=112,ol=None,skew=0):
    if ol is None:ol=n
    off=24+skew
    i=C.create_string_buffer(b'\x81'*off+raw+b'\x61'*64)
    o=C.create_string_buffer(b'\xaa'*(off+160));oi,oo=bytes(i),bytes(o)
    rc=f(C.addressof(i)+off,il,C.addressof(o)+off,ol);now=bytes(o)
    assert bytes(i)==oi and now[:off]==oo[:off] and now[off+n:]==oo[off+n:]
    if rc:assert now==oo;return rc,None
    return rc,now[off:off+n]
def main():
    p=argparse.ArgumentParser();p.add_argument('--linux-root',type=P.Path,required=True);p.add_argument('--compiler',type=P.Path,required=True);p.add_argument('--build',type=P.Path,required=True);a=p.parse_args()
    linux=a.linux_root.resolve();lock=load(linux);build=a.build.resolve();build.mkdir(parents=True,exist_ok=True);compiler=a.compiler.resolve()
    assert H.sha256(compiler.read_bytes()).hexdigest()==lock['compiler_sha256']
    src=(ROOT/'src/linux_sysinfo_stages_v1.hepta').read_bytes();old=(ROOT/'src/linux_compat_sysinfo_v1.hepta').read_bytes()
    assert src==author().encode() and old==combined().encode()
    refs=c_stages(linux,build);f,objs,so=build_link(build,compiler,src,old,'cold_a');g,objs2,so2=build_link(build,compiler,src,old,'cold_b')
    assert all(x.read_bytes()==y.read_bytes() for x,y in zip(objs,objs2)) and so.read_bytes()==so2.read_bytes()
    rng=random.Random(20261224);cases=[]
    boundary=sorted({0,1,2,1023,1024,4095,4096,U32-1,U32,U32+1,U64-1,U64,*(v for k in range(1,64) for v in ((1<<k)-1,1<<k,(1<<k)+1))})
    for r in boundary:
      for sw in (0,1,0xfffff,0x100000,(1<<52)-1,1<<52,U64):
        v=[rng.getrandbits(64) for _ in range(12)];v[4]=r;v[8]=sw;cases.append(make(v,r&65535,rng.getrandbits(48),tail=rng.getrandbits(32)))
    for _ in range(12000):
      v=[rng.getrandbits(rng.choice((16,20,32,40,52,64))) for _ in range(12)]
      cases.append(make(v,rng.getrandbits(16),rng.getrandbits(48),tail=rng.getrandbits(32)))
    d=H.sha256();scale_counts={'1':0,'4096':0}
    for k,raw in enumerate(cases):
      n=models(raw);c=project_model(n);assert model(raw)[0]==c
      scale_counts[str(struct.unpack_from('<I',n,104)[0])]+=1
      for native,project,prior in refs:
        assert cval(native,raw,112)==n and cval(project,n,64)==c and cval(prior,raw,64)==c
      for native,project,prior in (f,g):
        rc,n_actual=call(native,raw,112,skew=k%8);assert (rc,n_actual)==(0,n)
        assert call(project,n_actual,64,skew=k%8)==(0,c)
        assert call(prior,raw,64,skew=k%8)==(0,c)
      d.update(raw+n+c)
    # Standalone post-native compat supports both exact units over arbitrary
    # supplied raw numbers, not just values reached by our native candidate.
    post=0
    for k,raw in enumerate(cases[:2048]):
      for u in (1,4096):
        r=bytearray(raw);struct.pack_into('<I',r,104,u);r=bytes(r);c=project_model(r)
        for rf in refs:assert cval(rf[1],r,64)==c
        for h in (f,g):assert call(h[1],r,64,skew=k%8)==(0,c)
        d.update(r+c);post+=1
    guards=0
    for u in (0,1,2,4095,4096,4097,U32):
      r=make([U64]*12,65535,0x123456789abc,u,0xffffffff)
      for slot,n,valid in ((0,112,(4096,)),(1,64,(1,4096))):
        for il,ol in ((0,n),(111,n),(113,n),(112,0),(112,n-1),(112,n+1),(112,n)):
          if il==112 and ol==n and u in valid:continue
          for h in (f,g):assert call(h[slot],r,n,il,ol,guards%8)==(ERR,None)
          guards+=1
    # Earlier masked one-unit sum limit mutant becomes visible at native unit
    # and memory bytes even where the 64B final compat result remains identical.
    mutation=b'{"value":4503599627370495}';assert src.count(mutation)==1
    bad=src.replace(mutation,b'{"value":4503599627370494}')
    mutant,_,_=build_link(build,compiler,bad,old,'mutant_limit')
    raw=make([0,0,0,0,(1<<52)-1,0,0,0,0,0,0,0],0)
    expected=models(raw);assert cval(refs[0][0],raw,112)==expected
    rc,actual=call(mutant[0],raw,112);assert rc==0 and actual!=expected
    assert call(mutant[1],actual,64)==(0,project_model(expected))
    assert struct.unpack_from('<I',actual,104)[0]==4096 and struct.unpack_from('<I',expected,104)[0]==1
    mutations=['native_sum_limit_one_less_detected_at_112B_but_masked_at_64B']
    # Drop a wrap test via altered branch condition; C detects native bytes.
    old_line=b'branch wraps unchanged(ii,io) check_scale(ii,io,ram,swap,fits)';assert src.count(old_line)==1
    changed=src.replace(old_line,b'jump check_scale(ii,io,ram,swap,fits)')
    mw,_,_=build_link(build,compiler,changed,old,'mutant_wrap');r=make([0,0,0,0,U64,0,0,0,1,0,0,0],0)
    assert call(mw[0],r,112)!=(0,cval(refs[0][0],r,112));mutations.append('native_add_wrap_bypass')
    receipt={'linux_commit':lock['linux_commit'],'stage_source':ident(src),'prior_combined_source':ident(old),'compiler_sha256':lock['compiler_sha256'],'oracle_source':ident((build/'oracle_stages.c').read_bytes()),'native_stage_object':ident(objs[0].read_bytes()),'prior_combined_object':ident(objs[1].read_bytes()),'linked_shared_object':ident(so.read_bytes()),'cold_link_builds':2,'chain_cases_per_build':len(cases),'standalone_post_cases_per_build':post,'guard_cases_per_build':guards,'native_output_unit_counts':scale_counts,'transcript_sha256':d.hexdigest(),'negative_mutants':mutations,'live_reads':False,'copy_to_user':False,'default_dispatch_changed':False,'status':'PASS'}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
