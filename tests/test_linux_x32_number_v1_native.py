#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Cold native HIA vs original Linux generator-backed C scalar model; no syscalls."""
import argparse, ctypes as C, hashlib as H, json, pathlib as P, random, re, struct, subprocess as S, sys
ROOT=P.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
from author_linux_x32_number_v1 import author, load, ident
U64=(1<<64)-1
ERR=U64-21
BIT=0x40000000
def run(cmd,**kw): return S.run([str(x) for x in cmd],check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def names(header):
    return [(m[1],int(m[2])) for m in re.finditer(r'^#define __NR_([a-zA-Z0-9_]+) (\d+)$',header.read_text(),re.M) if not m[1].endswith('syscalls')]
def value_array(name,vals): return 'static const unsigned char '+name+'[548]={'+','.join('[%d]=1'%n for _,n in vals)+'};\n'
def original(linux,table,build):
    sh=linux/'scripts/syscallhdr.sh'; tbl=linux/'scripts/syscalltbl.sh'
    for abis,file in [('common','names_common.h'),('x32','names_x32.h'),('common,x32','names_both.h')]:
        run(['sh',sh,'--abis',abis,table,build/file])
    run(['sh',sh,'--abis','x32','--emit-nr','--prefix','x32_',table,build/'unistd_64_x32.h'])
    run(['sh',tbl,'--abis','common,x32',table,build/'syscalls_x32.h'])
    c=names(build/'names_common.h'); x=names(build/'names_x32.h')
    assert len(c)==339 and len(x)==36 and len(names(build/'names_both.h'))==375
    entry=(linux/'arch/x86/entry/entry_64.S').read_text()
    assert re.search(r'movslq\s+%eax, %rsi',entry)
    dispatch=(linux/'arch/x86/entry/syscall_64.c').read_text()
    assert 'nr -= __X32_SYSCALL_BIT;' in dispatch
    assert 'IS_ENABLED(CONFIG_X86_X32_ABI) && likely(nr < X32_NR_syscalls)' in dispatch
    header=(linux/'arch/x86/include/uapi/asm/unistd.h').read_text()
    bit=re.search(r'#define __X32_SYSCALL_BIT\s+(0x[\da-f]+)',header)[1]
    code=('#include <stdint.h>\n#include <string.h>\n#define __KERNEL__ 1\n#include "unistd_64_x32.h"\n#define X32_NR_syscalls (__NR_x32_syscalls)\n#define __X32_SYSCALL_BIT '+bit+'\n'+value_array('common_named',c)+value_array('special_named',x)+'''
#define __SYSCALL(n,s) [n]=#s,
#define __SYSCALL_NORETURN(n,s) __SYSCALL(n,s)
#define __SYSCALL_WITH_COMPAT(n,s,c) __SYSCALL(n,s)
#define __SYSCALL_COMPAT_NORETURN(n,s,c) __SYSCALL(n,s)
static const char * const symbols[X32_NR_syscalls]={
#include "syscalls_x32.h"
};
_Static_assert(X32_NR_syscalls==548,"unexpected original range");
uint64_t original(uint64_t raw, uint64_t enabled) {
    /* Exact scalar projection of pinned movslq and unsigned x32 subtraction.
     * No syscall_enter/regs/hardware/runtime reachability is modeled. */
    long orig=(int32_t)(uint32_t)raw;
    unsigned long nr=(unsigned long)orig;
    nr -= __X32_SYSCALL_BIT;
    if (nr >= X32_NR_syscalls) return UINT32_MAX;
    uint64_t category;
    if (!enabled) category=1;
    else if (!symbols[nr] || !strcmp(symbols[nr],"sys_ni_syscall"))
        category=(common_named[nr] || special_named[nr])?4:5;
    else if (common_named[nr]) category=2;
    else if (special_named[nr]) category=3;
    else __builtin_trap();
    return (category<<32)|nr;
}
''')
    src=build/'reference.c';src.write_text(code)
    result=[]
    for opt in ('O0','O2'):
        so=build/('reference_'+opt+'.so')
        run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-fPIC','-shared',src,'-o',so])
        f=C.CDLL(str(so)).original;f.argtypes=[C.c_uint64,C.c_uint64];f.restype=C.c_uint64
        result.append(f)
    return result
def native(build,compiler,source,label):
    obj=build/(label+'.o');obj.write_bytes(run([compiler],input=source,env={'PATH':''}))
    hdr=run(['readelf','-Wh',obj]).decode()
    assert 'REL (Relocatable file)' in hdr and 'Advanced Micro Devices X86-64' in hdr
    assert not run(['nm','-u',obj]).strip()
    so=build/(label+'.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,obj])
    assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    f=C.CDLL(str(so)).native_linux_x32_number_v1
    f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return f,obj
def call(f,raw,e,il=16,ol=8,skew=0):
    off=24+skew
    i=C.create_string_buffer(b'\x81'*off+struct.pack('<QQ',raw,e)+b'\x61'*64)
    o=C.create_string_buffer(b'\xaa'*(off+128));oi,oo=bytes(i),bytes(o)
    rc=f(C.addressof(i)+off,il,C.addressof(o)+off,ol);now=bytes(o)
    assert bytes(i)==oi and now[:off]==oo[:off] and now[off+8:]==oo[off+8:]
    if rc:
        assert now==oo
        return rc,None
    return rc,struct.unpack('<Q',now[off:off+8])[0]
def main():
    p=argparse.ArgumentParser();p.add_argument('--linux-root',type=P.Path,required=True);p.add_argument('--compiler',type=P.Path,required=True);p.add_argument('--build',type=P.Path,required=True);a=p.parse_args()
    linux=a.linux_root.resolve();table=load(linux);build=a.build.resolve();build.mkdir(parents=True,exist_ok=True)
    compiler=a.compiler.resolve();lock=json.loads((ROOT/'compatibility/linux-x32-number-v1-source-lock.json').read_text())
    assert H.sha256(compiler.read_bytes()).hexdigest()==lock['compiler_sha256']
    source=(ROOT/'src/linux_x32_number_v1.hepta').read_bytes();assert author(table).encode()==source
    refs=original(linux,table,build);f,o=native(build,compiler,source,'native_a');g,o2=native(build,compiler,source,'native_b')
    assert o.read_bytes()==o2.read_bytes()
    category_counts={str(i):0 for i in range(2,6)}
    for i in range(548): category_counts[str(refs[0](BIT+i,1)>>32)]+=1
    assert category_counts=={'2':333,'3':36,'4':6,'5':173}
    # exhaustive canonical range, native-only/gaps around range, high32 aliases,
    # sign edge, boundary, random full words; original C O0/O2 and two cold builds.
    lows=list(range(1024))+list(range(BIT-128,BIT+676))+[0x7fffffff,0x80000000,0x80000001,0xffffffff,0xc0000000,0xfffffffe]
    rng=random.Random(20261224)
    raw={lo|(h<<32) for lo in lows for h in (0,1,0x7fffffff,0x80000000,0xffffffff)}
    raw.update(rng.getrandbits(64) for _ in range(10000))
    raw.update((rng.getrandbits(32)<<32)|(BIT+rng.randrange(548)) for _ in range(3000))
    digest=H.sha256();count=0
    for r in sorted(raw):
        for e in (0,1):
            expected=refs[0](r,e);assert refs[1](r,e)==expected
            for h in (f,g): assert call(h,r,e,skew=count%8)==(0,expected),(r,e,expected)
            digest.update(struct.pack('<QQQ',r,e,expected));count+=1
    guards=0
    for r in (0,BIT,BIT+181,BIT+512,BIT+547,BIT+548,U64):
      for e in (0,1,2,3,U64,1<<32):
        for il,ol in ((0,8),(15,8),(17,8),(16,0),(16,7),(16,9),(0,0),(16,8)):
          if il==16 and ol==8 and e<=1:continue
          for h in (f,g): assert call(h,r,e,il,ol,guards%8)==(ERR,None)
          guards+=1
    mutants=[]
    # Compilable wrong range/tag, dropped common bit and wrong category by
    # literal edits. Source-lock regeneration rejects all; native C differential
    # independently observes a mismatch on the indicated input.
    for label,old,new,r in [('range',b'{"value":548}',b'{"value":547}',BIT+547),('tag',b'{"value":1073741824}',b'{"value":1073741825}',BIT),('noentry',b'{"value":17179869184}',b'{"value":21474836480}',BIT+181),('common_mask',b'{"value":17815993835271380991}',b'{"value":17815993835271380990}',BIT)]:
        assert source.count(old)==1
        bad=source.replace(old,new); assert bad!=author(table).encode()
        m,_=native(build,compiler,bad,'mutant_'+label)
        assert call(m,r,1)!=(0,refs[0](r,1)),label;mutants.append(label)
    receipt={'linux_commit':lock['linux_commit'],'source':ident(source),'compiler_sha256':lock['compiler_sha256'],'native_object':ident(o.read_bytes()),'generated_headers':{p.name:ident(p.read_bytes()) for p in sorted(build.glob('*.h'))},'oracle_source':ident((build/'reference.c').read_bytes()),'cases_per_native_build':count,'guard_cases_per_native_build':guards,'native_builds':2,'c_compilers':['gcc -O0','gcc -O2'],'gcc_version':run(['gcc','-dumpfullversion']).decode().strip(),'ld_version':run(['ld','--version']).decode().splitlines()[0],'category_counts':category_counts,'expected_transcript_sha256':digest.hexdigest(),'negative_mutants':mutants,'default_dispatch_changed':False,'syscalls_executed':False,'status':'PASS'}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
