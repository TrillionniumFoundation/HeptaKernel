#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original generated x64/IA32 table symbols and native HIA value-only tests."""
import argparse,ctypes as C,hashlib as H,json,pathlib as P,random,re,struct,sys
ROOT=P.Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
from author_linux_x86_number_values_v1 import author,load,ident
from author_linux_x32_number_v1 import author as author32,load as load32
from test_linux_x32_number_v1_native import run,names,original as original32,call as call32
U64=(1<<64)-1;ERR=U64-21;BIT=0x40000000
def value_array(name,vals):return 'static const unsigned char '+name+'[473]={'+','.join('[%d]=1'%n for _,n in vals)+'};\n'
def original(linux,build):
    tbl64=linux/'arch/x86/entry/syscalls/syscall_64.tbl';tbl32=linux/'arch/x86/entry/syscalls/syscall_32.tbl'
    sh=linux/'scripts/syscallhdr.sh';st=linux/'scripts/syscalltbl.sh'
    for abi,table,file,prefix in [('common',tbl64,'common_names.h',''),('common,64',tbl64,'unistd_64.h',''),('i386',tbl32,'unistd_32_ia32.h','ia32_')]:
        run(['sh',sh,'--abis',abi,'--emit-nr','--prefix',prefix,table,build/file])
    run(['sh',st,'--abis','common,64',tbl64,build/'syscalls_64.h'])
    run(['sh',st,'--abis','i386',tbl32,build/'syscalls_32.h'])
    assert 'return (int)regs->orig_ax;' in (linux/'arch/x86/entry/syscall_32.c').read_text()
    assert 'likely(nr < IA32_NR_syscalls)' in (linux/'arch/x86/entry/syscall_32.c').read_text()
    assert re.search(r'movslq\s+%eax, %rsi',(linux/'arch/x86/entry/entry_64.S').read_text())
    assert 'likely(nr < NR_syscalls)' in (linux/'arch/x86/entry/syscall_64.c').read_text()
    common=names(build/'common_names.h');x64=names(build/'unistd_64.h');i386=names(build/'unistd_32_ia32.h')
    assert (len(common),len(x64),len(i386))==(339,386,462)
    code='''#include <stdint.h>
#include <string.h>
#define __KERNEL__ 1
#include "unistd_64.h"
#include "unistd_32_ia32.h"
_Static_assert(__NR_syscalls==473 && __NR_ia32_syscalls==473,"original bounds");
'''+value_array('common_named',common)+value_array('x64_named',x64)+value_array('ia32_named',i386)+'''
#define __SYSCALL(n,s) [n]=#s,
#define __SYSCALL_NORETURN(n,s) __SYSCALL(n,s)
#define __SYSCALL_WITH_COMPAT(n,s,c) __SYSCALL(n,s)
#define __SYSCALL_COMPAT_NORETURN(n,s,c) __SYSCALL(n,s)
static const char *const table64[__NR_syscalls]={
#include "syscalls_64.h"
};
static const char *const native32[__NR_ia32_syscalls]={
#include "syscalls_32.h"
};
#undef __SYSCALL_WITH_COMPAT
#undef __SYSCALL_COMPAT_NORETURN
#define __SYSCALL_WITH_COMPAT(n,s,c) __SYSCALL(n,c)
#define __SYSCALL_COMPAT_NORETURN(n,s,c) __SYSCALL(n,c)
static const char *const compat32[__NR_ia32_syscalls]={
#include "syscalls_32.h"
};
#undef __SYSCALL
#undef __SYSCALL_NORETURN
#undef __SYSCALL_WITH_COMPAT
#undef __SYSCALL_COMPAT_NORETURN
#define __SYSCALL(n,s) [n]=0,
#define __SYSCALL_NORETURN(n,s) __SYSCALL(n,s)
#define __SYSCALL_WITH_COMPAT(n,s,c) [n]=1,
#define __SYSCALL_COMPAT_NORETURN(n,s,c) [n]=1,
static const unsigned char override32[__NR_ia32_syscalls]={
#include "syscalls_32.h"
};
uint64_t original(uint64_t raw,uint64_t profile,uint64_t enabled) {
    unsigned long nr=(unsigned long)(long)(int32_t)(uint32_t)raw;
    if(nr>= (profile==0?__NR_syscalls:__NR_ia32_syscalls))return UINT32_MAX;
    if(!enabled)return (1ULL<<32)|nr;
    const char *symbol=profile==0?table64[nr]:profile==1?native32[nr]:compat32[nr];
    const unsigned char *named=profile==0?x64_named:ia32_named;
    uint64_t c;
    if (!symbol || !strcmp(symbol,"sys_ni_syscall"))c=named[nr]?4:5;
    else if (profile==0)c=common_named[nr]?2:3;
    else if (profile==2 && override32[nr])c=3;
    else c=2;
    return (c<<32)|nr;
}
'''
    src=build/'oracle_x86.c';src.write_text(code);result=[]
    for opt in ('O0','O2'):
      so=build/('x86_'+opt+'.so');run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-fPIC','-shared',src,'-o',so])
      f=C.CDLL(str(so)).original;f.argtypes=[C.c_uint64,C.c_uint64,C.c_uint64];f.restype=C.c_uint64;result.append(f)
    return result
def build_link(build,compiler,source,x32,label):
    objects=[]
    for name,data in [('x86',source),('x32',x32)]:
      obj=build/(label+'_'+name+'.o');obj.write_bytes(run([compiler],input=data,env={'PATH':''}))
      hdr=run(['readelf','-Wh',obj]).decode()
      assert 'REL (Relocatable file)' in hdr and 'Advanced Micro Devices X86-64' in hdr and not run(['nm','-u',obj]).strip()
      objects.append(obj)
    so=build/(label+'.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*objects])
    assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    d=C.CDLL(str(so));fs=[]
    for name in ('native_linux_x86_number_values_v1','native_linux_x32_number_v1'):
      f=getattr(d,name);f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;fs.append(f)
    return fs,objects,so
def call(f,raw,mode,e,il=24,ol=8,skew=0):
    off=24+skew;i=C.create_string_buffer(b'\x81'*off+struct.pack('<QQQ',raw,mode,e)+b'\x61'*64)
    o=C.create_string_buffer(b'\xaa'*(off+128));oi,oo=bytes(i),bytes(o)
    rc=f(C.addressof(i)+off,il,C.addressof(o)+off,ol);now=bytes(o)
    assert bytes(i)==oi and now[:off]==oo[:off] and now[off+8:]==oo[off+8:]
    if rc:assert now==oo;return rc,None
    return rc,struct.unpack('<Q',now[off:off+8])[0]
def main():
    p=argparse.ArgumentParser();p.add_argument('--linux-root',type=P.Path,required=True);p.add_argument('--compiler',type=P.Path,required=True);p.add_argument('--build',type=P.Path,required=True);a=p.parse_args()
    linux=a.linux_root.resolve();lock=load(linux);table=load32(linux);build=a.build.resolve();build.mkdir(parents=True,exist_ok=True);compiler=a.compiler.resolve()
    assert H.sha256(compiler.read_bytes()).hexdigest()==lock['compiler_sha256']
    src=(ROOT/'src/linux_x86_number_values_v1.hepta').read_bytes();x32=(ROOT/'src/linux_x32_number_v1.hepta').read_bytes()
    assert src==author(linux).encode() and x32==author32(table).encode()
    refs=original(linux,build);x32build=build/'x32_reference';x32build.mkdir(exist_ok=True);r32=original32(linux,table,x32build)
    f,objs,so=build_link(build,compiler,src,x32,'cold_a');g,objs2,so2=build_link(build,compiler,src,x32,'cold_b')
    assert all(x.read_bytes()==y.read_bytes() for x,y in zip(objs,objs2)) and so.read_bytes()==so2.read_bytes()
    counts={}
    for mode in range(3):
      c={str(k):0 for k in range(2,6)}
      for n in range(473):c[str(refs[0](n,mode,1)>>32)]+=1
      counts[str(mode)]=c
    assert counts=={'0':{'2':333,'3':36,'4':17,'5':87},'1':{'2':441,'3':0,'4':21,'5':11},'2':{'2':340,'3':99,'4':23,'5':11}}
    rng=random.Random(20261224);raw=set()
    lows=list(range(1024))+list(range(BIT-64,BIT+612))+[0x7fffffff,0x80000000,0x80000001,0xffffffff,0xc0000000,0xfffffffe]
    raw.update(lo|(hi<<32) for lo in lows for hi in (0,1,0x7fffffff,0x80000000,0xffffffff))
    raw.update(rng.getrandbits(64) for _ in range(10000))
    raw.update((rng.getrandbits(32)<<32)|rng.randrange(473) for _ in range(3000))
    d=H.sha256();nx=0;no=0
    for k,r in enumerate(sorted(raw)):
      for m,e in ((0,1),(1,1),(2,1),(2,0)):
        expected=refs[0](r,m,e);assert refs[1](r,m,e)==expected
        for h in (f,g):assert call(h[0],r,m,e,skew=k%8)==(0,expected),(r,m,e,expected)
        d.update(struct.pack('<QQQQ',r,m,e,expected));nx+=1
      # Pure x64/x32 number profile composition through both physically linked
      # native exports. This is not live syscall selection/entry/permissions.
      for e in (0,1):
        expected64=refs[0](r,0,1);expected32=r32[0](r,e);assert r32[1](r,e)==expected32
        expect_pair=(expected64,expected32)
        for h in (f,g):
          a64=call(h[0],r,0,1,skew=k%8);a32=call32(h[1],r,e,skew=k%8)
          assert a64==(0,expected64) and a32==(0,expected32)
          # Original x64 numeric range and x32 range never overlap.
          assert not (a64[1]!=0xffffffff and a32[1]!=0xffffffff)
        d.update(struct.pack('<QQQQ',r,e,*expect_pair));no+=1
    guards=0
    for r in (0,472,473,BIT,BIT+548,U64):
      for m,e in ((0,0),(0,1),(1,0),(1,1),(2,0),(2,1),(2,2),(3,1),(U64,U64)):
        for il,ol in ((0,8),(23,8),(25,8),(24,0),(24,7),(24,9),(24,8)):
          if il==24 and ol==8 and (m,e) in ((0,1),(1,1),(2,0),(2,1)):continue
          for h in (f,g):assert call(h[0],r,m,e,il,ol,guards%8)==(ERR,None)
          guards+=1
    mutants=[]
    for label,old,new,r,m,e in [
      ('range',b'{"value":473}',b'{"value":472}',472,0,1),
      ('category',b'{"value":12884901888}',b'{"value":8589934592}',13,0,1),
      ('compat_profile',b'pick32_pon:u64 = const() {"value":1}',b'pick32_pon:u64 = const() {"value":2}',113,2,1)]:
        assert src.count(old)==1,label
        h,_,_=build_link(build,compiler,src.replace(old,new),x32,'mutant_'+label)
        assert call(h[0],r,m,e)!=(0,refs[0](r,m,e)),label;mutants.append(label)
    receipt={'linux_commit':lock['linux_commit'],'source':ident(src),'prior_x32_source':ident(x32),'compiler_sha256':lock['compiler_sha256'],'oracle_source':ident((build/'oracle_x86.c').read_bytes()),'generated_headers':{p.name:ident(p.read_bytes()) for p in sorted(build.glob('*.h'))},'x86_object':ident(objs[0].read_bytes()),'x32_object':ident(objs[1].read_bytes()),'linked_shared_object':ident(so.read_bytes()),'cold_link_builds':2,'x86_cases_per_build':nx,'x64_x32_linked_pair_cases_per_build':no,'guard_cases_per_build':guards,'category_counts':counts,'transcript_sha256':d.hexdigest(),'negative_mutants':mutants,'default_dispatch_changed':False,'syscalls_executed':False,'status':'PASS'}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
