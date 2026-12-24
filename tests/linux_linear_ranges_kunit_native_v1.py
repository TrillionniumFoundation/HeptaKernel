#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact original linear-ranges KUnit bodies on ordinary copied numerical tuples."""
import argparse,hashlib,json,re,struct,subprocess,tempfile
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
LINUX="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d";PARENT="a9960bad9d0aaa9714109a10ae68895ab1f0c365"
SOURCE_ROOT=ROOT/"tests/linux_reference/linear_ranges_kunit_locked"
ORIG={"test":("lib/tests/test_linear_ranges.c","f482be00f1bc371927dd2f38e8a61a746b5326b2","3146bc55a9d61bbc85187c1cd926d44cae6280446376e47b8255726f80124922"),"impl":("lib/linear_ranges.c","c85583678f6b52a494f8c321ce2d307bdb6845ce","a32731df043412761ec05a2a763a475d7e192c1d29646d1da61099f441df416a"),"header":("include/linux/linear_range.h","0f3037f1a94f58667ca7c5200dfda78afafe0cfd","026713855a629d26c515f426e4d3090b10fd79f096f8d4d614243bbbdf3fc091")}
SOURCES=[("linux_div_u64_scalar_v1","726b9ac0e2dbb711e07231ee31f8366cdf2900a45e4c215246b7dd2d64b8cca3","a254342e1c71929cb493e01085b1875755cb09fcc3d22613dc1885b4ac1cff3b"),("linux_linear_range_copied_values_v1","ef9f1a843410d98031928a703c238f785d6c8d16b77f769d7613cd9ed300f9ee","fd9faaf70679d9f4029b0ccaaf31c5dbb503e32fe05d745e1ea9a4b8c6b622be"),("linux_linear_range_count_array_values_v1","9be07376f82f7207a6cbd538d23310e841f28b1b9b87e724b0c6705bcacc64d3","f5617b0cf033e8f8a52704ba55698cca908d2c792f0434b04b0ed2f59823282c")]
EXPORTS={"native_linux_linear_range_get_v1":[3]*5,"native_linux_linear_range_low_v1":[3]*5,"native_linux_linear_range_high_v1":[3]*5,"native_linux_linear_range_count_array2_value_v1":[3,3,3,3,1]}
COMPILER_SHA="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
HOST=ROOT/"tests/fixtures/linux_linear_ranges_kunit_v1/host.c"
ROUND=ROOT/"tests/fixtures/linux_linear_range_copied_values_v1"

def sha(x):return hashlib.sha256(x).hexdigest()
def blob(x):return hashlib.sha1(b"blob "+str(len(x)).encode()+b"\0"+x).hexdigest()
def run(*args,**kw):
    p=subprocess.run([str(a) for a in args],capture_output=True,**kw)
    if p.returncode:raise RuntimeError(f"exit {p.returncode}: {p.stderr.decode(errors='replace')[:4000]}")
    return p.stdout
def original(k):
    path,b,h=ORIG[k];data=(SOURCE_ROOT/path).read_bytes();assert blob(data)==b and sha(data)==h;return data

def native_build(comp,d):
    objs=[];records=[];modules=[]
    for name,ss,os in SOURCES:
        src=(ROOT/"src"/(name+".hepta")).read_bytes();assert sha(src)==ss
        raw=run(comp,input=src,env={"PATH":""});assert sha(raw)==os and raw==run(comp,input=src,env={"PATH":""})
        obj=d/(name+".o");obj.write_bytes(raw);objs.append(obj);abi=d/(name+".abi")
        run("objcopy","--dump-section",".hia.abi="+str(abi),obj,d/(name+"-copy.o"))
        ar=abi.read_bytes();assert ar[:8]==b"HIALVW01";ver,n,stride=struct.unpack_from("<QQQ",ar,8);assert ver==1 and stride==320
        module_records=[]
        for i in range(n):
            off=32+i*320;kind,length,arity,result,effects=struct.unpack_from("<5Q",ar,off)
            module_records.append({"name":ar[off+168:off+168+length].decode(),"kind":kind,"parameters":list(struct.unpack_from("<"+"Q"*arity,ar,off+40)),"result":result,"effects":effects})
        records+=module_records;modules.append({"module":name,"source_sha256":ss,"object_sha256":os,"object_bytes":len(raw),"abi":module_records})
    assert len(records)==11 and sum(x["kind"]==2 for x in records)==9
    assert {x["name"]:x["parameters"] for x in records if x["kind"]==2 and x["name"] in EXPORTS}==EXPORTS
    assert all(x["result"]==1 and x["effects"]==8 for x in records if x["kind"]==2 and x["name"] in EXPORTS)
    reloc=sum(len(re.findall(rb"R_X86_64_PLT32",run("readelf","-Wr",o))) for o in objs);assert reloc==5
    shared=[]
    for order,inputs in (("forward",objs),("reverse",objs[::-1])):
        so=d/("linear-"+order+".so");run("ld","-shared","-z","noexecstack","-Bsymbolic","--no-undefined",*inputs,"-o",so)
        assert not run("nm","-u",so).strip() and b"NEEDED" not in run("readelf","-d",so) and b"There are no relocations" in run("readelf","-Wr",so)
        shared.append({"order":order,"sha256":sha(so.read_bytes()),"bytes":so.stat().st_size})
    rejection=subprocess.run(["ld","-shared","--no-undefined",str(objs[1]),str(objs[2]),"-o",str(d/"missing.so")],capture_output=True)
    assert rejection.returncode!=0
    return {"objects":modules,"native_abi_records":11,"exports":9,"typed_PLT32":reloc,"actual_shared":shared,"missing_div_rejected":rejection.returncode}

def main():
    assert __debug__
    p=argparse.ArgumentParser();p.add_argument("--compiler",required=True,type=Path);p.add_argument("--report",required=True,type=Path);a=p.parse_args()
    comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    test,impl,header=original("test"),original("impl"),original("header")
    body=test[test.index(b"#define RANGE1_MIN 10"):test.index(b"static struct kunit_case range_test_cases[] = {")];assert test.count(b"KUNIT_CASE(")==4
    arrays=[]
    for name in (b"linear_range_get_value_array",b"linear_range_get_selector_low_array"):
        start=impl.index(b"int "+name+b"(");end=impl.index(b"\n}",start)+2;arrays.append(impl[start:end])
    array_body=b"\n".join(arrays)+b"\n"
    r1=(ROUND/"round.inc").read_bytes();r2=(ROUND/"round_alias.inc").read_bytes();assert sha(r1)=="c0ee4615033348a7a630fdbeb9be51e18a7b5567c69a427eaca7f7b6e8df0b1e" and sha(r2)=="39fcc528424348215e6dabdc4684c1c53497725d63e28d81f5dcfd083bf9500c"
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);sh=d/"linux";sh.mkdir()
        for name,data in {"types.h":b"#include <stdbool.h>\n#include <stddef.h>\n","errno.h":b"#define EINVAL 22\n","export.h":b"#define EXPORT_SYMBOL_GPL(x)\n","module.h":b"#define MODULE_DESCRIPTION(x)\n#define MODULE_LICENSE(x)\n","kernel.h":r1+r2,"linear_range.h":header}.items():(sh/name).write_bytes(data)
        (d/"original.c").write_bytes(impl);(d/"host.c").write_bytes(HOST.read_bytes());(d/"linear_array_body.inc").write_bytes(array_body);(d/"linear_kunit_body.inc").write_bytes(body)
        native=native_build(comp,d);base=["cc","-std=gnu11","-fno-builtin","-I.","-ffile-prefix-map="+str(d)+"=."]
        san=["-O2","-fsanitize=undefined","-fno-sanitize-recover=all"]
        profiles=[];canonical=None
        def build(name,order,flags):
            if order:
                run(*base,*flags,"-DHOST_NATIVE=1","host.c","-L.","-Wl,-rpath,$ORIGIN","-Wl,--no-undefined","-l:linear-"+order+".so","-o",name,cwd=d)
                imports=run("nm","-D",d/name).decode();assert all(re.search(r"\bU "+n+r"$",imports,flags=re.M) for n in EXPORTS)
            else:
                run(*base,*flags,"-c","original.c","-o",name+".o",cwd=d);run(*base,*flags,"-DHOST_NATIVE=0","host.c",name+".o","-o",name,cwd=d)
            return d/name
        configs=[("original-O0",None,["-O0"]),("original-O2",None,["-O2"]),("original-UBSan",None,san)]+[("native-"+o+"-"+n,o,f) for o in ("forward","reverse") for n,f in (("O0",["-O0"]),("O2",["-O2"]),("host-UBSan",san))]
        for name,order,flags in configs:
            exe=build(name,order,flags);proc=subprocess.run([str(exe)],capture_output=True)
            assert proc.returncode==0,(name,proc.stderr)
            assert proc.stdout.rstrip().endswith(b"SUMMARY 28 69 0"),proc.stdout.splitlines()[-1:]
            assert proc.stderr==(b"NATIVE_CALLS 9 15 7 1\n" if order else b""),proc.stderr
            if canonical is None:canonical=proc.stdout
            else:assert proc.stdout==canonical,name
            profiles.append({"name":name,"exit":0,"binary_sha256":sha(exe.read_bytes()),"transcript_sha256":sha(proc.stdout),"oracle_api_calls":28,"native_direct_scalar_or_count_calls":32 if order else 0})
        needle=b"KUNIT_EXPECT_EQ(test, (int)RANGE_NUM_VALS, ret);";assert body.count(needle)==1
        (d/"linear_kunit_body.inc").write_bytes(body.replace(needle,b"KUNIT_EXPECT_EQ(test, (int)RANGE_NUM_VALS + 1, ret);",1))
        wrong=build("wrong-expected","forward",["-O2"]);q=subprocess.run([str(wrong)],capture_output=True)
        assert q.returncode==1 and q.stdout.rstrip().endswith(b"SUMMARY 28 69 1") and b"assertion failed" in q.stderr
        report={"schema":"hepta-linear-ranges-original-kunit-ordinary-copied-v1","status":"PASS","linux_commit":LINUX,"candidate_parent":PARENT,"original_files":{k:{"path":v[0],"git_blob":v[1],"sha256":v[2]} for k,v in ORIG.items()},"compiler_sha256":COMPILER_SHA,"host_adapter_sha256":sha(HOST.read_bytes()),"original_kunit_body_sha256":sha(body),"original_kunit_body_bytes":len(body),"exact_original_two_array_loops_sha256":sha(array_body),"exact_array_loops":"Original C host traversal retained; only scalar get/low providers routed to HIA, no native general array route claimed.","original_registered_bodies":4,"original_assertions_per_profile":69,"original_api_calls_per_profile":28,"original_C_calls":28*3,"native_calls":32*6,"native_calls_by_entry_per_profile":{"get":9,"low":15,"high":7,"count_array2":1},"native":native,"profiles":profiles,"wrong_expected":{"exit":1,"failed_assertions":1,"stdout_sha256":sha(q.stdout)},"scope":"Ordinary copied numerical tuples with actual original KUnit assertions and exact C array traversal, original whole C O0/O2/UBSan and native user-space forward/reverse. Original source and previous native objects unchanged. No actual register, device, driver, voltage, kernel, production, or stock KUnit operation. Native wrapper UBSan does not instrument HIA.","stock_KUnit":"NOT_RUN","full_linux":"HOLD"}
        a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
        print(json.dumps({"status":"PASS","original_api_calls":84,"actual_native_calls":192,"assertions_per_profile":69,"transcript_sha256":sha(canonical)}))
if __name__=="__main__":main()
