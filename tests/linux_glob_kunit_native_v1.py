#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original parametric glob KUnit body on plain literal buffers, never filesystem paths."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parents[1]
LINUX="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
PARENT="33281c15f6ceec3cc236a17ab70551133e0f727b"
FILES={
    "kunit":("tests/linux_reference/glob_kunit_locked/lib/tests/glob_kunit.c","362b1eda8e5bc49781a20d1dc7d2d65bf2b68248","e2b90056f2429fd41e7d5ef60171970f6e11091c4948a2f8f4446035c5ba9c04"),
    "glob":("tests/linux_reference/glob_locked/lib/glob.c","c80d9dd736b4f928cc6a6646a616eb7d4844673e","cc6839be18d762ce5f23fc30c67a3a441d25ac9cc5618fe6c3c95f548de9f1ff"),
    "header":("tests/linux_reference/glob_locked/include/linux/glob.h","91595e750936e515ba0d829c53b31f89cd2fb943","9b00eeea75caa1fed7b687b6d3383d473bebd361e9e899b869520629e1e7ff9c"),
}
COMPILER_SHA="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
SOURCE_SHA="2d6e3e37abac47f3dc00a176eced0a94c3baf613fa52778de4b1d0b88c8eced5"
OBJECT_SHA="61d0756be8bb5fb30bcc7cab0525b54ea756f39d877cea21acb5035f7e8137fc"
EXPORTS=("native_linux_glob_match_v1","native_linux_glob_match_len_v1")
HOST=ROOT/"tests/fixtures/linux_glob_kunit_v1/host.c"

def sha(data):return hashlib.sha256(data).hexdigest()
def git_blob(data):return hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()
def run(*args,**kwargs):
    proc=subprocess.run([str(a) for a in args],capture_output=True,**kwargs)
    if proc.returncode:raise RuntimeError(f"command exit {proc.returncode}: {proc.stderr.decode(errors='replace')}")
    return proc.stdout
def locked(name):
    path,blob,digest=FILES[name];data=(ROOT/path).read_bytes()
    assert git_blob(data)==blob and sha(data)==digest
    return data

def native_build(comp,source,d):
    raw=run(comp,input=source,env={"PATH":""})
    assert sha(raw)==OBJECT_SHA and raw==run(comp,input=source,env={"PATH":""})
    obj=d/"glob.o";obj.write_bytes(raw);abi=d/"abi.bin"
    run("objcopy","--dump-section",".hia.abi="+str(abi),obj,d/"copy.o")
    data=abi.read_bytes();assert data[:8]==b"HIALVW01" and struct.unpack_from("<QQQ",data,8)==(1,2,320)
    records=[]
    for i in range(2):
        off=32+320*i;kind,length,arity,result,effects=struct.unpack_from("<5Q",data,off)
        records.append({"name":data[off+168:off+168+length].decode(),"kind":kind,"parameters":list(struct.unpack_from("<"+"Q"*arity,data,off+40)),"result":result,"effects":effects})
    assert records==[{"name":name,"kind":2,"parameters":[6,6],"result":1,"effects":10} for name in EXPORTS]
    assert not re.search(rb"R_X86_64_\w+",run("readelf","-Wr",obj))
    so=d/"glob_native.so";run("ld","-shared","-z","noexecstack","-Bsymbolic","--no-undefined",obj,"-o",so)
    assert not run("nm","-u",so).strip() and b"NEEDED" not in run("readelf","-d",so)
    assert b"There are no relocations" in run("readelf","-Wr",so)
    return {"object_sha256":sha(raw),"object_bytes":len(raw),"duplicate_native_compile_exact":True,"abi":records,"shared_sha256":sha(so.read_bytes())}

def main():
    assert __debug__
    p=argparse.ArgumentParser();p.add_argument("--compiler",required=True,type=Path);p.add_argument("--report",required=True,type=Path);args=p.parse_args()
    comp=args.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    source=(ROOT/"src/linux_glob_v1.hepta").read_bytes();assert sha(source)==SOURCE_SHA
    kunit,original,header=locked("kunit"),locked("glob"),locked("header")
    start=b"struct glob_test_case {";end=b"static struct kunit_case glob_kunit_test_cases[] = {"
    assert kunit.count(start)==kunit.count(end)==1 and kunit.count(b"KUNIT_CASE_PARAM(")==1
    body=kunit[kunit.index(start):kunit.index(end)]
    assert body.count(b"{ .pat = ")==64 and body.count(b"KUNIT_EXPECT_EQ_MSG(")==1
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);shim=d/"linux";shim.mkdir()
        shims={"types.h":"#include <stdbool.h>\n#include <stddef.h>\n","compiler.h":"#define __pure __attribute__((pure))\n#define fallthrough __attribute__((fallthrough))\n","module.h":"#define MODULE_DESCRIPTION(x)\n#define MODULE_LICENSE(x)\n","export.h":"#define EXPORT_SYMBOL(x)\n"}
        for name,content in shims.items():(shim/name).write_text(content)
        (shim/"glob.h").write_bytes(header);(d/"original.c").write_bytes(original);(d/"host.c").write_bytes(HOST.read_bytes());(d/"glob_kunit_body.inc").write_bytes(body)
        native=native_build(comp,source,d);base=["cc","-std=gnu11","-fno-builtin","-I.","-ffile-prefix-map="+str(d)+"=."]
        variants=[("original-O0-signed",False,["-O0","-fsigned-char"]),("original-O2-signed",False,["-O2","-fsigned-char"]),("original-O2-unsigned",False,["-O2","-funsigned-char"]),("original-strict-UBSan",False,["-O2","-fsanitize=undefined","-fno-sanitize-recover=all"]),("native-O0",True,["-O0"]),("native-O2",True,["-O2"]),("native-host-UBSan",True,["-O2","-fsanitize=undefined","-fno-sanitize-recover=all"])]
        def build(name,is_native,flags):
            if is_native:
                run(*base,*flags,"-DHOST_NATIVE=1","host.c","-L.","-Wl,-rpath,$ORIGIN","-Wl,--no-undefined","-l:glob_native.so","-o",name,cwd=d)
                imports=run("nm","-D",d/name).decode()
                assert all(re.search(r"\bU "+n+r"$",imports,flags=re.M) for n in EXPORTS)
                assert b"glob_native.so" in run("readelf","-d",d/name)
            else:
                obj=name+".o"
                run(*base,*flags,"-Dglob_match=original_glob_match","-Dglob_match_len=original_glob_match_len","-c","original.c","-o",obj,cwd=d)
                run(*base,*flags,"-DHOST_NATIVE=0","host.c",obj,"-o",name,cwd=d)
            return d/name
        profiles=[];canonical=None
        for name,is_native,flags in variants:
            exe=build(name,is_native,flags);actual=run(exe)
            assert actual.rstrip().endswith(b"SUMMARY 64 64 64 0") and sum(line.startswith(b"CALL ") for line in actual.splitlines())==64
            if canonical is None:canonical=actual
            else:assert actual==canonical,name
            profiles.append({"name":name,"exit":0,"consumer_sha256":sha(exe.read_bytes()),"transcript_sha256":sha(actual),"transcript_bytes":len(actual)})
        needle=b'{ .pat = "a", .str = "a", .expected = true }'
        assert body.count(needle)==1
        (d/"glob_kunit_body.inc").write_bytes(body.replace(needle,needle.replace(b"true",b"false"),1))
        wrong=build("wrong-expected",True,["-O2"]);p=subprocess.run([str(wrong)],capture_output=True)
        assert p.returncode==1 and p.stdout.rstrip().endswith(b"SUMMARY 64 64 64 1") and b"assertion failed" in p.stderr
        report={"schema":"hepta-glob-kunit-ordinary-host-v1","status":"PASS","linux_commit":LINUX,"candidate_parent":PARENT,"original_files":{name:{"repo_path":row[0],"git_blob":row[1],"sha256":row[2]} for name,row in FILES.items()},"ordinary_host_compiler":run("cc","--version").decode().splitlines()[0],"compiler_sha256":COMPILER_SHA,"source_sha256":SOURCE_SHA,"host_adapter_sha256":sha(HOST.read_bytes()),"original_param_and_test_body_sha256":sha(body),"original_param_and_test_body_bytes":len(body),"registered_original_bodies":1,"executed_original_body":"glob_test_match","original_parameters_per_profile":64,"original_assertions_per_profile":64,"additional_bounded_variant_calls_per_profile":64,"original_C_calls":64*2*4,"native_calls":64*2*3,"profiles":profiles,"native":native,"wrong_expected":{"exit":p.returncode,"failed_assertions":1,"stdout_sha256":sha(p.stdout),"stderr_sha256":sha(p.stderr)},"scope":"Exact original parametric body under ordinary literal host assertion shim, plus clearly separate bounded variant with identical public literals. Original C whole source including existing function bodies compiled. No actual filesystem, device list, policy, kernel, or original KUnit runtime. Host-wrapper UBSan does not instrument HIA.","stock_KUnit":"NOT_RUN","full_linux":"HOLD"}
        args.report.parent.mkdir(parents=True,exist_ok=True);args.report.write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
        assert canonical is not None
        print(json.dumps({"status":"PASS","original_rows_per_profile":64,"extension_rows_per_profile":64,"true_original_C_calls":512,"native_calls":384,"transcript_sha256":sha(canonical),"wrong_expected_exit":1}))

if __name__=="__main__":main()
