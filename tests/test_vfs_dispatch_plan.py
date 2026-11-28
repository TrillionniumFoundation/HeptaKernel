#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bounded native dispatch preflight for pinned Linux vfs_read/vfs_write."""
import argparse, contextlib, ctypes as c, hashlib, itertools, json, random, struct, subprocess, tempfile
from pathlib import Path
import platform
COMPILER_PROFILES={"experimental965":"b78a0a4475f71c027d86e2221737e052ad5dba6711eac3a4ddf6e9faeba775bd"}
LINUX_SHA="3b0f4859b379dce907d3836354bbc1d1fd8af98b84189630125126021f343f23"
LINUX_BLOB="ccaaa454dce0240a38c1cb0fa88896dd347b541f"
MAX=(1<<63)-1
MASK=(1<<64)-1
ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/"src/vfs_dispatch_plan.hepta"
def sha(x):return hashlib.sha256(x).hexdigest()
def run(args,**kw):return subprocess.run(args,check=True,**kw).stdout
def oracle(path,work):
    raw=path.read_bytes()
    assert sha(raw)==LINUX_SHA
    assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==LINUX_BLOB
    s=raw.decode()
    bodies=[]
    for name in ("vfs_read","vfs_write"):
        p=s.index("ssize_t "+name+"(")
        bodies.append(s[p:s.index("\n}",p)+2])
    code="""#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
typedef int64_t loff_t;
typedef int64_t ssize_t;
#define __user
#define FMODE_READ 1u
#define FMODE_WRITE 2u
#define FMODE_CAN_READ 4u
#define FMODE_CAN_WRITE 8u
#define EBADF 9
#define EINVAL 22
#define EFAULT 14
#define READ 0
#define WRITE 1
#define MAX_RW_COUNT (0x7fffffffU & ~4095U)
#define unlikely(x) (x)
#define current ((void *)0)
struct file;
struct file_operations {
 ssize_t (*read)(struct file *,char *,size_t,loff_t *);
 ssize_t (*write)(struct file *,const char *,size_t,loff_t *);
 unsigned read_iter,write_iter;
};
struct file { unsigned f_mode; const struct file_operations *f_op; };
static uint64_t original_count, dispatched_count, stages, route;
static unsigned allowed, direction, end_count, increments;
static int verify_result;
static char buf[1]; static loff_t position;
static bool access_ok(const void *b,size_t n) {
 if(b!=buf || n!=original_count || stages) __builtin_trap();
 stages=1;return allowed;
}
static int rw_verify_area(int rw,struct file *f,loff_t *p,size_t n) {
 (void)f;if((unsigned)rw!=direction || p!=&position || n!=original_count || stages!=1) __builtin_trap();
 stages=3;return verify_result;
}
static void file_start_write(struct file *f) {
 (void)f;if(stages!=3 || !direction || verify_result) __builtin_trap();stages=7;
}
static void file_end_write(struct file *f) {
 (void)f;if(stages!=7 || increments!=1 || end_count++) __builtin_trap();
}
static ssize_t record(unsigned rw,unsigned which,const void *b,size_t n,loff_t *p) {
 if(rw!=direction || b!=buf || p!=&position || route || stages!=(rw?7:3)) __builtin_trap();
 route=which;dispatched_count=n;return 0;
}
static ssize_t direct_read(struct file *f,char *b,size_t n,loff_t *p) {
 (void)f;return record(0,1,b,n,p);
}
static ssize_t direct_write(struct file *f,const char *b,size_t n,loff_t *p) {
 (void)f;return record(1,1,b,n,p);
}
static ssize_t new_sync_read(struct file *f,char *b,size_t n,loff_t *p) {
 (void)f;return record(0,2,b,n,p);
}
static ssize_t new_sync_write(struct file *f,const char *b,size_t n,loff_t *p) {
 (void)f;return record(1,2,b,n,p);
}
static void fsnotify_access(struct file *f) {(void)f;__builtin_trap();}
static void fsnotify_modify(struct file *f) {(void)f;__builtin_trap();}
static void add_rchar(void *p,ssize_t n) {(void)p;(void)n;__builtin_trap();}
static void add_wchar(void *p,ssize_t n) {(void)p;(void)n;__builtin_trap();}
static void inc_syscr(void *p) {(void)p;if(direction || stages!=3 || increments++) __builtin_trap();}
static void inc_syscw(void *p) {(void)p;if(!direction || stages!=7 || increments++) __builtin_trap();}
"""+"\n".join(bodies)+"""
void observe(uint64_t rw,uint64_t mode,uint64_t cap,uint64_t access,uint64_t count,
 uint64_t verify,uint64_t direct,uint64_t iter,uint64_t *out) {
 direction=rw;allowed=access;original_count=count;verify_result=(int)(int64_t)verify;
 stages=route=dispatched_count=end_count=increments=0;
 struct file_operations ops={direct?direct_read:0,direct?direct_write:0,iter,iter};
 struct file f={(mode?(rw?FMODE_WRITE:FMODE_READ):0)|(cap?(rw?FMODE_CAN_WRITE:FMODE_CAN_READ):0),&ops};
 ssize_t ret=rw?vfs_write(&f,buf,count,&position):vfs_read(&f,buf,count,&position);
 if(increments!=(stages>=3 && !verify_result) || end_count!=(rw && stages==7)) __builtin_trap();
 out[0]=0;out[1]=(uint64_t)ret;out[2]=dispatched_count;out[3]=stages;out[4]=route;
}
"""
    p=work/"oracle.c";p.write_text(code)
    so=work/"oracle.so"
    run(["cc","-O2","-fwrapv","-fPIC","-shared","-std=gnu11",str(p),"-o",str(so)])
    lib=c.CDLL(str(so));f=lib.observe
    f.argtypes=[c.c_uint64]*8+[c.POINTER(c.c_uint64)]
    f.restype=None
    def observe(row):
        out=(c.c_uint64*5)();f(*row,out);return tuple(out)
    return observe
def native(compiler,work,profile,source=None):
    source=SOURCE.read_bytes() if source is None else source
    expected_compiler=COMPILER_PROFILES[profile]
    assert sha(compiler.read_bytes())==expected_compiler
    a,b=(run([str(compiler)],input=source,stdout=subprocess.PIPE,env={"PATH":""}) for _ in range(2))
    assert a==b and a.startswith(b"\x7fELF\x02\x01")
    (work/"subject.hepta").write_bytes(source)
    obj=work/"subject.o";obj.write_bytes(a);so=work/"subject.so"
    assert run(["nm","-u",str(obj)],stdout=subprocess.PIPE)==b""
    run(["ld","-shared","-z","noexecstack","-o",str(so),str(obj)])
    linked_bytes=so.read_bytes()
    for binary in (obj,so):
        scratch=Path(f"{binary}.extract-copy")
        run(["objcopy","--dump-section",f".text={binary}.text",str(binary),str(scratch)])
        scratch.unlink()
    assert obj.read_bytes()==a and so.read_bytes()==linked_bytes
    text=Path(f"{obj}.text").read_bytes()
    assert text==Path(f"{so}.text").read_bytes()
    lib=c.CDLL(str(so));f=lib.f0
    f.argtypes=[c.c_void_p,c.c_uint64]*3;f.restype=c.c_uint32
    def observe(request,capacity=40):
        g=b"\xa5"*32
        q=c.create_string_buffer(g+request+g)
        p=c.create_string_buffer(g+b"\xc7"*capacity+g)
        x=c.create_string_buffer(g*3)
        ptr=lambda b:c.addressof(b)+32
        rc=f(ptr(q),len(request),ptr(p),capacity,ptr(x),32)
        assert q.raw==g+request+g+b"\0" and x.raw==g*3+b"\0"
        assert p.raw[:32]==g and p.raw[32+capacity:]==g+b"\0"
        if capacity<40:
            assert rc==1 and p.raw[32:32+capacity]==b"\xc7"*capacity
            return None
        assert p.raw[72:32+capacity]==b"\xc7"*(capacity-40)
        words=struct.unpack_from("<5Q",p.raw,32)
        assert words[0]==rc
        return words
    return observe,dict(source_sha256=sha(source),object_sha256=sha(a),text_sha256=sha(text),compiler_sha256=expected_compiler,compiler_profile=profile,linux_source_sha256=LINUX_SHA)
def main():
    p=argparse.ArgumentParser();p.add_argument("--compiler",type=Path,required=True);p.add_argument("--linux-source",type=Path,required=True);p.add_argument("--report",type=Path);p.add_argument("--artifacts",type=Path,required=True);a=p.parse_args()
    assert platform.machine()=="x86_64"
    a.artifacts.mkdir(parents=True,exist_ok=False);work=a.artifacts.resolve()
    ref=oracle(a.linux_source,work)
    hia,report=native(a.compiler.resolve(),work,"experimental965")
    cases=0;outcomes=set()
    def check(row,capacity=40):
        nonlocal cases
        expected=ref(row);actual=hia(struct.pack("<8Q",*row),capacity)
        assert actual==expected,(row,actual,expected)
        cases+=1;outcomes.add((row[0],actual[1],actual[3],actual[4]))
    limit=2147479552
    counts=(0,1,limit-1,limit,limit+1,MAX,MAX+1,MASK)
    errors=(0,MASK-12,MASK-21,MASK-74,MASK-4094)
    for rw,mode,cap,access,direct,iter in itertools.product(range(2),repeat=6):
        for cnt,err in itertools.product(counts,errors):
            check((rw,mode,cap,access,cnt,err,direct,iter))
    rng=random.Random(730477)
    for _ in range(10000):
        check((*[rng.randrange(2) for _ in range(4)],rng.getrandbits(64),rng.choice(errors),rng.randrange(2),rng.randrange(2)),56)
    expected_categories=set()
    for rw in range(2):
        expected_categories.update((rw,err,stage,0) for err,stage in ((MASK-8,0),(MASK-21,0),(MASK-13,1)))
        expected_categories.update((rw,err,3,0) for err in errors[1:])
        expected_categories.update((rw,0,3+4*rw,route) for route in (1,2))
        expected_categories.add((rw,MASK-21,3+4*rw,0))
    assert outcomes==expected_categories,(outcomes,expected_categories)
    wire=struct.pack("<8Q",0,1,1,1,limit+1,0,1,1)
    malformed=[wire[:i] for i in range(64)]+[wire+b"x"]
    for i in (0,1,2,3,6,7):
        row=[0,1,1,1,limit+1,0,1,1];row[i]=2
        malformed.append(struct.pack("<8Q",*row))
    for err in (1,MAX,MASK-4095):
        row=[0,1,1,1,limit+1,err,1,1];malformed.append(struct.pack("<8Q",*row))
    for req in malformed:assert hia(req)==(2,0,0,0,0)
    for i in range(40):assert hia(wire,i) is None
    source=SOURCE.read_bytes()
    controls=[
      ("mode",b"yesm:bool = compare.ne(mm,z0)",b"yesm:bool = compare.eq(mm,mm)",(0,0,1,1,1,0,1,1)),
      ("capability",b"cy:bool = compare.ne(cc,cz)",b"cy:bool = compare.eq(cc,cc)",(1,1,0,1,1,0,1,1)),
      ("access",b"ay:bool = compare.ne(aa,az)",b"ay:bool = compare.eq(aa,aa)",(1,1,1,0,1,0,1,1)),
      ("verify",b"vy:bool = compare.eq(ver,vz)",b"vy:bool = compare.eq(ver,ver)",(1,1,1,1,1,MASK-12,1,0)),
      ("clamp",b"kover:bool = compare.gt(kn,kmax)",b"kover:bool = compare.lt(kn,kmax)",(0,1,1,1,limit+1,0,1,0)),
      ("priority",b"dy:bool = compare.ne(sd,sz)",b"dy:bool = compare.eq(sd,sz)",(0,1,1,1,1,0,1,1)),
      ("missing-op",b"iy:bool = compare.ne(ii,iz)",b"iy:bool = compare.eq(ii,ii)",(0,1,1,1,1,0,0,0)),
      ("write-bracket",b"sflag:u64 = int.mul.wrap(sw,sfour)",b"sflag:u64 = const() {\"value\":0}",(1,1,1,1,1,0,1,0))]
    detected=[]
    for name,old,new,row in controls:
        assert source.count(old)==1
        sub=work/name;sub.mkdir()
        bad,identity=native(a.compiler.resolve(),sub,"experimental965",source.replace(old,new))
        expected=ref(row);actual=bad(struct.pack("<8Q",*row))
        assert actual!=expected,(name,row,actual,expected)
        detected.append(dict(name=name,expected=expected,actual=actual,**identity))
    assert len({report["object_sha256"],*(m["object_sha256"] for m in detected)})==1+len(controls)
    report.update(status="PASS",full_linux_acceptance="HOLD",linux_oracle_cases=cases,malformed_requests=len(malformed),short_replies=40,branch_categories=len(outcomes),semantic_mutants=detected,live_permission_hooks=False,live_access_ok=False,live_file_operations=False,linux_syscall_implemented=False)
    out=json.dumps(report,sort_keys=True)
    if a.report:a.report.write_text(out+"\n")
    print(out)
if __name__=="__main__":main()
