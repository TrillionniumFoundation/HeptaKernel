#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bounded native numeric preflight for pinned Linux rw_verify_area."""
import argparse, contextlib, ctypes as c, hashlib, itertools, json, random, struct, subprocess, tempfile
from pathlib import Path
import platform
COMPILER_PROFILES={"experimental965":"b78a0a4475f71c027d86e2221737e052ad5dba6711eac3a4ddf6e9faeba775bd"}
LINUX_SHA="3b0f4859b379dce907d3836354bbc1d1fd8af98b84189630125126021f343f23"
LINUX_BLOB="ccaaa454dce0240a38c1cb0fa88896dd347b541f"
MAX=(1<<63)-1
MASK=(1<<64)-1
ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/"src/vfs_rw_range.hepta"
def sha(x):return hashlib.sha256(x).hexdigest()
def run(args,**kw):return subprocess.run(args,check=True,**kw).stdout
def oracle(path,work):
    raw=path.read_bytes()
    assert sha(raw)==LINUX_SHA
    assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==LINUX_BLOB
    s=raw.decode()
    p=s.index("static inline bool unsigned_offsets(")
    helper=s[p:s.index("\n}",p)+2]
    p=s.index("int rw_verify_area(")
    body=s[p:s.index("EXPORT_SYMBOL(rw_verify_area);",p)]
    code="""#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
typedef int64_t loff_t;
typedef int64_t ssize_t;
struct file_operations { unsigned fop_flags; };
struct file { const struct file_operations *f_op; };
#define FOP_UNSIGNED_OFFSET 1u
#define EINVAL 22
#define EOVERFLOW 75
#define READ 0
#define MAY_READ 4
#define MAY_WRITE 2
#define unlikely(x) (x)
static unsigned calls, observed_mask, observed_presence;
static uint64_t observed_count, observed_position;
static int security_file_permission(struct file *file,int mask) {
    (void)file; if(calls!=0) __builtin_trap();
    calls=1; observed_mask=mask; return 0;
}
static int fsnotify_file_area_perm(struct file *file,int mask,const loff_t *ppos,size_t count) {
    (void)file; if(calls!=1 || observed_mask!=(unsigned)mask) __builtin_trap();
    calls=2; observed_presence=ppos!=0; observed_count=count;
    observed_position=ppos?(uint64_t)*ppos:0; return 0;
}
""" + helper + "\n" + body + """
void observe(uint64_t count,uint64_t pos,unsigned present,unsigned uns,unsigned rw,
             uint64_t *result,uint64_t *tag) {
    const struct file_operations ops={uns?FOP_UNSIGNED_OFFSET:0};
    struct file f={&ops}; loff_t position=(loff_t)pos;
    calls=observed_mask=observed_presence=0; observed_count=observed_position=0;
    int r=rw_verify_area(rw,&f,present?&position:0,count);
    *result=(uint64_t)(int64_t)r;
    if(r) { if(calls!=0) __builtin_trap(); *tag=0; }
    else {
        if(calls!=2 || observed_mask!=(rw?MAY_WRITE:MAY_READ)
           || observed_presence!=present || observed_count!=count
           || observed_position!=(present?pos:0)) __builtin_trap();
        *tag=rw+1;
    }
}
"""
    p=work/"oracle.c";p.write_text(code)
    so=work/"oracle.so"
    run(["cc","-O2","-fwrapv","-fPIC","-shared","-std=gnu11",str(p),"-o",str(so)])
    lib=c.CDLL(str(so));f=lib.observe
    f.argtypes=[c.c_uint64]*2+[c.c_uint]*3+[c.POINTER(c.c_uint64)]*2
    f.restype=None
    def observe(row):
        r,t=c.c_uint64(),c.c_uint64()
        f(*row,c.byref(r),c.byref(t));return 0,r.value,t.value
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
    def observe(request,capacity=24):
        g=b"\xa5"*32
        q=c.create_string_buffer(g+request+g)
        p=c.create_string_buffer(g+b"\xc7"*capacity+g)
        x=c.create_string_buffer(g*3)
        ptr=lambda b:c.addressof(b)+32
        rc=f(ptr(q),len(request),ptr(p),capacity,ptr(x),32)
        assert q.raw==g+request+g+b"\0" and x.raw==g*3+b"\0"
        assert p.raw[:32]==g and p.raw[32+capacity:]==g+b"\0"
        if capacity<24:
            assert rc==1 and p.raw[32:32+capacity]==b"\xc7"*capacity
            return None
        assert p.raw[56:32+capacity]==b"\xc7"*(capacity-24)
        words=struct.unpack_from("<3Q",p.raw,32)
        assert words[0]==rc
        return words
    return observe,dict(source_sha256=sha(source),object_sha256=sha(a),text_sha256=sha(text),compiler_sha256=expected_compiler,compiler_profile=profile,linux_source_sha256=LINUX_SHA)
def main():
    p=argparse.ArgumentParser();p.add_argument("--compiler",type=Path,required=True);p.add_argument("--linux-source",type=Path,required=True);p.add_argument("--report",type=Path);p.add_argument("--artifacts",type=Path,required=True);a=p.parse_args()
    assert platform.machine()=="x86_64"
    a.artifacts.mkdir(parents=True,exist_ok=False);work=a.artifacts.resolve()
    ref=oracle(a.linux_source,work)
    hia,report=native(a.compiler.resolve(),work,"experimental965")
    cases=0; outcomes=set()
    def check(row,capacity=24):
        nonlocal cases
        expected=ref(row);actual=hia(struct.pack("<5Q",*row),capacity)
        assert expected==actual,(row,expected,actual)
        outcomes.add((row[2],row[3],row[4],actual[1],actual[2]));cases+=1
    values=(0,1,2,MAX-1,MAX,MAX+1,MAX+2,MASK-2,MASK-1,MASK)
    for row in itertools.product(values,values,range(2),range(2),range(2)):check(row)
    rng=random.Random(7304)
    for _ in range(10000):
        pos=rng.getrandbits(64);cnt=rng.getrandbits(64)
        if rng.randrange(2):cnt=rng.choice((0,1,MAX,(-pos)&MASK,((1<<63)-pos)&MASK))
        check((cnt,pos,rng.randrange(2),rng.randrange(2),rng.randrange(2)),40)
    directed=[
       ((MAX+1,0,0,0,0),(0,MASK-21,0)),
       ((1,MASK,1,1,0),(0,MASK-74,0)),
       ((0,MASK,1,1,1),(0,0,2)),
       ((MAX,MAX+1,1,1,0),(0,0,1)),
       ((1,MAX,1,0,1),(0,MASK-21,0)),
       ((1,MAX,1,1,1),(0,0,2)),
       ((1,MASK,0,0,0),(0,0,1)),
       ((0,MASK,1,0,0),(0,MASK-21,0))]
    for row,expected in directed:
        assert ref(row)==expected and hia(struct.pack("<5Q",*row))==expected
    wire=struct.pack("<5Q",0,1,1,0,0)
    malformed=[wire[:i] for i in range(40)]+[wire+b"x"]
    malformed += [struct.pack("<5Q",0,1,2,0,0),struct.pack("<5Q",0,1,1,2,0),struct.pack("<5Q",0,1,1,0,2)]
    for req in malformed:assert hia(req)==(2,0,0)
    for i in range(24):assert hia(wire,i) is None
    source=SOURCE.read_bytes()
    controls=[
      ("count-signed",b"branch cvalid has_position(crr,cc,cpv,cpr,cu,cw) invalid(crr)",b"jump has_position(crr,cc,cpv,cpr,cu,cw)",(MAX+1,0,0,0,0)),
      ("negative-bound",b"crosses:bool = compare.ge(bc,magnitude)",b"crosses:bool = compare.gt(bc,magnitude)",(1,MASK,1,1,0)),
      ("negative-policy",b"branch nallowed negative_bound(nr,nc,np,nw) invalid(nr)",b"branch nallowed invalid(nr) negative_bound(nr,nc,np,nw)",(0,MASK,1,0,0)),
      ("positive-cross",b"qbad:bool = bool.and(qcross,qstrict)",b"qbad:bool = bool.or(qcross,qstrict)",(1,MAX,1,1,1))]
    detected=[]
    for name,old,new,row in controls:
        assert source.count(old)==1
        sub=work/name;sub.mkdir()
        bad,identity=native(a.compiler.resolve(),sub,"experimental965",source.replace(old,new))
        expected=ref(row);actual=bad(struct.pack("<5Q",*row))
        assert actual!=expected,(name,row,actual,expected)
        detected.append(dict(name=name,expected=expected,actual=actual,**identity))
    assert len({report["object_sha256"],*(m["object_sha256"] for m in detected)})==1+len(controls)
    report.update(status="PASS",full_linux_acceptance="HOLD",linux_oracle_cases=cases,directed_expectations=len(directed),malformed_requests=len(malformed),short_replies=24,branch_categories=len(outcomes),semantic_mutants=detected,live_permission_hooks=False,linux_syscall_implemented=False)
    out=json.dumps(report,sort_keys=True)
    if a.report:a.report.write_text(out+"\n")
    print(out)
if __name__=="__main__":main()
