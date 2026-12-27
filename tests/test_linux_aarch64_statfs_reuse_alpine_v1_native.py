#!/usr/bin/env python3
"""AArch64 original C anonymous copied record modes, separate signed emulator profile."""
import argparse
import ctypes as C
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import random
import re
import struct
import subprocess as S

BUDGET=15*1024**2
DEP_SHA="3b9ea514291aefdeb45e5623d3060188f87c680852bca10da49bdd61b5bbf89b"
LAYOUT_SHA="a1fd3ec6dd4fb89fd93bc312fa64a912ad1ef7a034fd46ba45354bd6a328b1d2"
PPC_SHA="a3638d739b3f7c0ffeb04da480b0129e8d2f2ec9aa49550172fb006087d0aa66"
V29_SHA="70244fe158b4db3eb3cc97147e2753b58c3210321efb0156170ae146745e860d"
ALPINE_SHA="b2f1dffa639afa28168b650159968b3313553cd5df56f22a2a0965657c769860"
VERIFIER_BLOB="72b3b7a05f5960ead440c12528219b5f9afc0c0b"
EXPORTS=("native_linux_statfs_native64_v1","native_linux_statfs_native64_statfs64_v1")
U64=2**64-1;U32=2**32-1;ERR=2**64-22
SOURCE_SHA={"fs/statfs.c":"34e684be1575eb3ce9938a01a8fd2d62e92b0be8fac1a46092884f7600905398",
             "include/linux/statfs.h":"9881aa51a81f449582b9166e8c4e30dd561211d2482b766f728d1c473eec9243"}
GENERATOR_SHA={"scripts/headers_install.sh":"bbd99d01cd3149ff0e23c6b0cc84f4d58620fb40a8e6b27fb5dd907a039a524d",
                "scripts/unifdef.c":"3d3523b648e4f8a76d443e8b3e0bc9b1a286a24736dc12c21c6d8379ff265dde"}


def ident(b):
    return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),
            "git_blob_sha1":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}


def checked(path,sha):
    b=path.read_bytes();assert ident(b)["sha256"]==sha
    return json.loads(b)


def run(*args,**kw):return S.run([str(x) for x in args],check=True,capture_output=True,**kw).stdout


def guard(root,external):
    st=os.statvfs(root);n=external+sum(p.stat().st_size for p in root.rglob("*") if p.is_file())
    assert st.f_bavail*st.f_frsize>=5.3*1024**3 and st.f_favail>=70000 and n<=BUDGET,(n,BUDGET)
    return n


def restore_headers(d,linux,generated,deps,root,external):
    d.mkdir();scripts=d/"scripts";scripts.mkdir();out=d/"include";out.mkdir()
    for path,sha in GENERATOR_SHA.items():
        data=(linux/path).read_bytes();assert ident(data)["sha256"]==sha
        p=d/path;p.write_bytes(data)
    run("gcc","-O2",scripts/"unifdef.c","-o",scripts/"unifdef")
    identities={}
    for row in deps:
        src=linux/row["input_path"] if row["input_git_blob"] else generated
        i=ident(src.read_bytes());assert i["sha256"]==row["input_sha256"]
        if row["input_git_blob"]:assert i["git_blob_sha1"]==row["input_git_blob"]
        dest=out/row["installed_path"];dest.parent.mkdir(parents=True,exist_ok=True)
        run("sh",scripts/"headers_install.sh",src,dest,cwd=d)
        o=ident(dest.read_bytes());assert o["sha256"]==row["installed_sha256"],row["installed_path"]
        identities[row["installed_path"]]=o;guard(root,external)
    return out,identities


def original(linux,layout):
    s=(linux/"fs/statfs.c").read_text();h=(linux/"include/linux/statfs.h").read_text()
    for path,sha in SOURCE_SHA.items():assert ident((linux/path).read_bytes())["sha256"]==sha
    def rec(n):return re.search(r"^struct "+n+r" \{.*?^\};",h,re.M|re.S).group()
    def fn(n):return re.search(r"^static int "+n+r"\(.*?^}",s,re.M|re.S).group()
    # Original internal copy routines and declaration are the only original
    # bodies used. The copy callback is an ordinary local fixture buffer.
    code='''#include <asm/statfs.h>
typedef __u64 u64;
#define __user
#define EFAULT 14
#define EOVERFLOW 75
_Static_assert(sizeof(long)==8 && __BYTE_ORDER__==__ORDER_LITTLE_ENDIAN__,"actual AArch64 LP64");
static void *memset(void*d,int v,unsigned long n){unsigned char*a=d;for(unsigned long i=0;i<n;i++)a[i]=(unsigned char)v;return d;}
static void *memcpy(void*d,const void*s,unsigned long n){unsigned char*a=d;const unsigned char*b=s;for(unsigned long i=0;i<n;i++)a[i]=b[i];return d;}
static int copied(void*d,const void*s,unsigned long n){memcpy(d,s,n);return 0;}
#define copy_to_user copied
'''+rec("kstatfs")+"\n"+fn("do_statfs_native")+"\n"+fn("do_statfs64")+'''
_Static_assert(sizeof(struct kstatfs)==120&&sizeof(struct statfs)==120&&sizeof(struct statfs64)==120,"exact raw120 native layout");
_Static_assert(__builtin_offsetof(struct kstatfs,f_blocks)==16&&__builtin_offsetof(struct kstatfs,f_fsid)==56&&__builtin_offsetof(struct kstatfs,f_spare)==88,"original copied local struct layout");
'''
    for t in ("statfs","statfs64"):
        for k,v in sorted(layout.items()):
            if not k.startswith(t+"_"):continue
            f=k[len(t)+1:]
            if f=="size":expr="sizeof(struct "+t+")"
            elif f=="alignment":expr="_Alignof(struct "+t+")"
            elif f.endswith("_offset"):expr="__builtin_offsetof(struct "+t+","+f.removesuffix("_offset")+")"
            elif f.endswith("_width"):expr="sizeof(((struct "+t+"*)0)->"+f.removesuffix("_width")+")"
            elif f.endswith("_count"):expr="sizeof(((struct "+t+"*)0)->"+f.removesuffix("_count")+") / sizeof(((struct "+t+"*)0)->"+f.removesuffix("_count")+"[0])"
            elif f.endswith("_element_signed"):
                expr="((__typeof__(((struct "+t+"*)0)->"+f.removesuffix("_element_signed")+"[0]))-1 < 0)"
            elif f.endswith("_signed"):
                expr="((__typeof__(((struct "+t+"*)0)->"+f.removesuffix("_signed")+"))-1 < 0)"
            else:raise ValueError(k)
            code+=f'_Static_assert(({expr})=={v},"fixed prior {k}");\n'
    return code


def corpus():
    rng=random.Random(321706);edges=(0,1,2**31-1,2**31,U32,U32+1,U64-1,U64,2**63,2**63-1)
    xs=[bytes(120)]
    for k in range(16):
        for val in edges:
            b=bytearray(120);off=min(k*8,112);b[off:off+8]=val.to_bytes(8,"little");xs.append(bytes(b))
    xs.extend(rng.randbytes(120) for _ in range(512));assert len(xs)==673
    return xs


def payload(xs,bad):
    result=bytearray()
    for i,b in enumerate(xs):
        expected=bytearray(b)
        if bad and i==0:expected[0]^=1
        result+=struct.pack("<i",0)+b+expected
    return bytes(result)


def fixture_code(original_code,n):
    return original_code+'''
struct row{int rc;unsigned char in[120],out[120];};
_Static_assert(sizeof(struct row)==244&&__builtin_offsetof(struct row,in)==4&&__builtin_offsetof(struct row,out)==124,"fixed copied row");
extern const struct row hepta_rows[];
static int evaluate(void){
 for(unsigned i=0;i<ROW_COUNT;i++){
  const struct row*r=&hepta_rows[i];struct kstatfs st;memcpy(&st,r->in,120);
  unsigned char out[144];
  for(int mode=0;mode<2;mode++){
   for(unsigned j=0;j<144;j++)out[j]=0xa7;
   int rc=mode?do_statfs64(&st,(void*)out):do_statfs_native(&st,(void*)out);
   if(rc!=r->rc)return 1;
   for(unsigned j=0;j<144;j++)if(out[j]!=(rc||j>=120?0xa7:r->out[j]))return 2;
  }
 }return 0;
}
__attribute__((noreturn)) void _start(void){
 register unsigned long x0 __asm__("x0")=evaluate();
 register unsigned long x8 __asm__("x8")=93;
 __asm__ volatile("svc 0"::"r"(x0),"r"(x8):"memory");
 __builtin_unreachable();
}
'''.replace("ROW_COUNT",str(n))


def invoke(f,raw,n=120,il=None,ol=None):
    il=len(raw) if il is None else il;ol=n if ol is None else ol
    ib=C.create_string_buffer(b"A"*13+raw+b"B"*17)
    ob=C.create_string_buffer(b"\xa7"*(n+30))
    i=bytes(ib);o=bytes(ob)
    rc=f(C.addressof(ib)+13,il,C.addressof(ob)+13,ol)
    assert bytes(ib)==i and bytes(ob)[:13]==o[:13] and bytes(ob)[13+n:]==o[13+n:]
    if rc:assert bytes(ob)==o
    return rc,bytes(ob)[13:13+n]


def rodata(raw):
    assert raw[:7]==b"\x7fELF\x02\x01\x01"
    hdr=struct.unpack_from("<H",raw,18)[0];assert hdr==183
    off=struct.unpack_from("<Q",raw,40)[0];ent,n,si=struct.unpack_from("<HHH",raw,58)
    sh=[struct.unpack_from("<IIQQQQIIQQ",raw,off+i*ent) for i in range(n)]
    st=sh[si];names=raw[st[4]:st[4]+st[5]]
    values=[raw[r[4]:r[4]+r[5]] for r in sh if names[r[0]:].split(b"\0",1)[0]==b".rodata"]
    assert len(values)==1;return values[0]


def main():
    p=argparse.ArgumentParser()
    for n in ("stage","build","linux-uapi","statfs-root","generated-types","layout-deps","layout-report","ppc-receipt","v29-receipt",
              "joint-a","joint-b","cross-root","alpine-package","qemu","alpine-verifier","alpine-receipt"):
        p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args();root=a.stage.resolve();d=a.build.resolve();assert d.parent==root;d.mkdir()
    dep=checked(a.layout_deps,DEP_SHA);report=checked(a.layout_report,LAYOUT_SHA);layout=report["profiles"]["arm64"]
    assert layout["actual_target_elf_identity"]==[183,2,1,1] and layout["values"]["statfs_size"]==layout["values"]["statfs64_size"]==120
    old=checked(a.ppc_receipt,PPC_SHA);v29=checked(a.v29_receipt,V29_SHA)
    alp=checked(a.alpine_receipt,ALPINE_SHA);ver=a.alpine_verifier.resolve();assert ident(ver.read_bytes())["git_blob_sha1"]==VERIFIER_BLOB
    spec=importlib.util.spec_from_file_location("signed_verifier",ver);mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
    pack=a.alpine_package.resolve();q=a.qemu.resolve()
    binary,sign=mod.signed_verify(pack,d);assert sign==alp["signed_package"] and binary==q.read_bytes();del binary
    assert b"INTERP" not in run("readelf","-Wl",q) and b"(NEEDED)" not in run("readelf","-Wd",q)
    linux=a.linux_uapi.resolve();statfs=a.statfs_root.resolve();cc=a.cross_root.resolve()
    external_files=[q,ver,a.alpine_receipt,a.layout_deps,a.layout_report,a.ppc_receipt,a.v29_receipt,a.joint_a,a.joint_b,a.generated_types]
    external_files += [pack/n for n in mod.PINS]+[linux/p for p in GENERATOR_SHA]+[statfs/p for p in SOURCE_SHA]
    external_files += [linux/row["input_path"] for row in dep if row["input_git_blob"]]
    external=sum(t.stat().st_size for t in external_files);peak=guard(root,external)
    gcc=cc/"usr/bin/aarch64-linux-gnu-gcc";assert ident(gcc.read_bytes())["sha256"]==layout["compiler_sha256"]
    env=dict(os.environ,LD_LIBRARY_PATH=str(cc/"usr/lib/x86_64-linux-gnu"),PATH=str(cc/"usr/bin")+":/usr/bin:/bin")
    clean={"PATH":"/usr/bin:/bin","LC_ALL":"C","HOME":str(d)}
    xs=corpus();digest=hashlib.sha256();spares=0;HIA_guards=0
    libs=[]
    for path in (a.joint_a,a.joint_b):
        assert ident(path.read_bytes())==v29["provider"];lib=C.CDLL(str(path.resolve()));libs.append(lib)
    for mode,symbol in enumerate(EXPORTS):
        for b in xs:
            digest.update(struct.pack("<Q",0)+b)
            for lib in libs:
                f=getattr(lib,symbol);f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
                assert invoke(f,b)==(0,b)
            if mode:spares+=int(b[88:]!=bytes(32))
        for lib in libs:
            f=getattr(lib,symbol)
            for il,ol in ((0,120),(119,120),(121,120),(120,0),(120,119),(120,121)):
                assert invoke(f,xs[0],120,il,ol)[0]==ERR;HIA_guards+=1
    assert digest.hexdigest()==old["transcript_sha256"] and spares==557 and HIA_guards==24
    code=fixture_code(original(statfs,layout["values"]),len(xs));cold=[]
    for label in ("a","b"):
        stage=d/("cold_"+label);stage.mkdir()
        headers,headerids=restore_headers(stage/"header_export",linux,a.generated_types.resolve(),dep,root,external)
        c=stage/"original.c";c.write_text(code)
        refs={};fixtures={}
        flags=["-ffreestanding","-fno-builtin","-fno-pie","-fno-stack-protector","-nostdlib","-static","-Wl,-e,_start","-nostdinc","-I"+str(headers)]
        for bad in (False,True):
            name="negative" if bad else "positive"
            dat=stage/(name+".bin");dat.write_bytes(payload(xs,bad))
            assert ident(dat.read_bytes())==old["fixture_objects"]["m0_"+name]["payload"]
            asm=stage/(name+".S");asm.write_text('.section .rodata,"a",@progbits\n.balign 4\n.global hepta_rows\n.type hepta_rows,@object\nhepta_rows:\n.incbin "'+dat.name+'"\n.size hepta_rows,.-hepta_rows\n')
            obj=stage/(name+"_data.o")
            run(gcc,*flags,"-c",asm.name,"-o",obj.name,env=env,cwd=stage)
            assert rodata(obj.read_bytes())==dat.read_bytes();peak=max(peak,guard(root,external))
            fixtures[name]={"payload":ident(dat.read_bytes()),"assembly":ident(asm.read_bytes()),"target_data_object":ident(obj.read_bytes())}
            for opt in (("O2",) if bad else ("O0","O2")):
                k=opt+("_negative" if bad else "");caller=stage/(k+".o");exe=stage/k
                run(gcc,"-"+opt,*flags,"-c",c.name,"-o",caller.name,env=env,cwd=stage)
                run(gcc,*flags,caller.name,obj.name,"-o",exe.name,env=env,cwd=stage)
                hdr=run("readelf","-Wh",exe);assert b"ELF64" in hdr and b"AArch64" in hdr and b"little endian" in hdr and b"EXEC" in hdr
                assert not run("nm","-u",exe).strip()
                result=S.run([str(q),str(exe)],capture_output=True,timeout=20,env=clean)
                assert result.returncode==(2 if bad else 0) and not result.stdout and not result.stderr
                refs[k]={"source":ident(c.read_bytes()),"caller":ident(caller.read_bytes()),"binary":ident(exe.read_bytes()),"rc":result.returncode}
                peak=max(peak,guard(root,external))
        cold.append({"originals":refs,"fixtures":fixtures,"restored_exact_header_map":headerids})
    assert cold[0]==cold[1]
    result={"status":"PASS_AARCH64_ORIGINAL_C_COPIED_RAW120_IN_INDEPENDENT_ALPINE_STATIC_PROFILE",
            "profile":"arm64","original_pinned_Linux_commit":"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
            "layout_inventory_sha256":LAYOUT_SHA,"layout_dependencies_sha256":DEP_SHA,"exact_ppc_prior_corpus_receipt":PPC_SHA,
            "prior_joint_v29_receipt":V29_SHA,"x64_joint_provider":v29["provider"],"selected_exports":list(EXPORTS),
            "original_whole_source_SHA256":SOURCE_SHA,"generator_source_SHA256":GENERATOR_SHA,
            "independently_recovered_exact_generated_types_header":ident(a.generated_types.read_bytes()),
            "actual_C_target_compiler":ident(gcc.read_bytes()),"alpine_receipt":ALPINE_SHA,"signed_qemu_binary":sign["binary"],
            "cases_each_x64_provider":1346,"actual_original_target_C_modes_per_row":2,"full_original_rows":673,
            "raw_spare_or_padding_nonzero":spares,"overflow_no_write_per_provider":0,"guards":HIA_guards,
            "transcript_sha256":digest.hexdigest(),"two_cold_C_original_results_exact":True,
            "original_target_replay":cold[0],"counted_external_input_bytes":external,
            "peak_complete_stage_bytes_before_receipt":peak,"budget":BUDGET,
            "old_exact_qemu_budget_HOLD_unchanged":True,"physical_target_hia":"HOLD",
            "scope":"only anonymous supplied fixed struct values and original copied conversion routines with local buffer copy mock; no actual syscall, file system, device, identity or kernel state; new target C qualification separate emulator"}
    (d/"receipt.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n");guard(root,external)
    print(json.dumps({"status":result["status"],"rows":len(xs),"cases_each_x64_provider":1346,
                      "spares":spares,"guards":HIA_guards,"peak":peak}))

if __name__=="__main__":main()
