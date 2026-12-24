#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay nine original cmdline bodies on literal text/number views, never apply options."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[1]
LOCK=ROOT/"compatibility/native-linux-cmdline-kunit-v1-source-lock.json"
HOST=ROOT/"tests/fixtures/linux_cmdline_kunit_v1/host.c"
KUNIT=ROOT/"tests/linux_reference/cmdline_kunit_locked/lib/tests/cmdline_kunit.c"
COMPILER_SHA="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
sys.dont_write_bytecode=True

def sha(data):return hashlib.sha256(data).hexdigest()
def blob(data):return hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()
def run(*args,**kwargs):
    p=subprocess.run([str(a) for a in args],capture_output=True,**kwargs)
    if p.returncode:raise RuntimeError(f"exit {p.returncode}: {p.stderr.decode(errors='replace')[:5000]}")
    return p.stdout

def verify_lock():
    raw=LOCK.read_bytes();j=json.loads(raw)
    assert j["schema"]=="ordinary-cmdline-kunit-v1-input-lock" and len(j["existing_dependencies"])==49 and len(j["original_new_files"])==5
    for row in j["existing_dependencies"]+j["original_new_files"]:
        p=(ROOT/row["path"]).resolve();assert p.is_relative_to(ROOT)
        data=p.read_bytes();assert (len(data),blob(data),sha(data))==(row["bytes"],row["git_blob"],row["sha256"]),row["path"]
    return j,sha(raw)

def main():
    assert __debug__
    p=argparse.ArgumentParser();p.add_argument("--compiler",required=True,type=Path);p.add_argument("--report",required=True,type=Path);args=p.parse_args()
    comp=args.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    lock,lock_sha=verify_lock()
    # These exact existing C/native ordinary graph builders are locked before imports.
    import linux_cmdline_values_native_v1 as values
    import linux_get_options_values_native_v1 as ranges
    import linux_cmdline_text_native_v1 as text
    source=KUNIT.read_bytes();start=b"static const char *cmdline_test_strings[] = {";end=b"static struct kunit_case cmdline_test_cases[] = {"
    assert source.count(start)==source.count(end)==1 and source.count(b"KUNIT_CASE(")==9
    body=source[source.index(start):source.index(end)]
    assert b"get_random_u8()" in body and body.count(b"get_random_u8()") == 2
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);graphs=[]
        for name,mod,original_prefix,old_name in [("values",values,"cmdline","report.json"),("ranges",ranges,"opts","report-get-options.json"),("text",text,"text","report-cmdline-text.json")]:
            n=d/(name+"-native");c=d/(name+"-c");n.mkdir();c.mkdir()
            _,nb=mod.hbuild(comp,mod.SOURCE.read_bytes(),n)
            _,cr,csha=mod.cbuild(c)
            old=json.loads((ROOT/"validation/native-linux-cmdline-values-v1-20261224"/old_name).read_text())["build"]
            project=lambda built:{m["module"]:(m["source_sha256"],m["object_sha256"]) for m in built["modules"]}
            assert project(nb)==project(old),(name,"native source/object identity differs")
            shared=n/"ordinary-lib.so";assert (n/"ordinary-lib-replay.so").read_bytes()==shared.read_bytes()
            assert b"NEEDED" not in run("readelf","-d",shared)
            assert not run("nm","-u",shared).strip()
            libs=[c/(original_prefix+str(i)+".so") for i in range(3)]
            assert all(q.is_file() for q in libs)
            graphs.append({"name":name,"native_lib":shared,"original_libs":libs,"record":{"name":name,"modules":nb["modules"],"shared_sha256":sha(shared.read_bytes()),"original_C_generated_source_sha256":csha,"original_profiles":cr,"unique_exports":nb["unique_exports"],"native_import_relocations":nb["native_import_relocations"]}})
        shutil.copytree(ROOT/"tests/linux_reference/cmdline_kunit_locked/include",d/"include")
        (d/"cmdline_kunit_body.inc").write_bytes(body);(d/"host.c").write_bytes(HOST.read_bytes())
        baseline=None;profiles=[]
        def build(name,is_native,flags):
            run("cc","-std=gnu11","-fno-builtin","-Iinclude","-ffile-prefix-map="+str(d)+"=.",*flags,"-DHOST_NATIVE="+str(int(is_native)),"host.c","-ldl","-o",name,cwd=d)
            return d/name
        def libs(is_native,i):return [g["native_lib"] if is_native else g["original_libs"][i] for g in graphs]
        configs=[("original-O0-signed",False,0,["-O0"]),("original-O2-signed",False,1,["-O2"]),("original-O2-unsigned",False,2,["-O2"]),("native-host-O0",True,0,["-O0"]),("native-host-O2",True,0,["-O2"]),("native-host-UBSan",True,0,["-O2","-fsanitize=undefined","-fno-sanitize-recover=all"])]
        expected=b"SUMMARY 8208 54 7 30 16911 0"
        for name,native,i,flags in configs:
            exe=build(name,native,flags);result=run(exe,*libs(native,i))
            assert result.rstrip().endswith(expected),result.splitlines()[-1:]
            if baseline is None:baseline=result
            else:assert result==baseline,name
            profiles.append({"name":name,"exit":0,"consumer_sha256":sha(exe.read_bytes()),"transcript_sha256":sha(result),"transcript_bytes":len(result)})
        needle=re.compile(rb'\{\s*"0",\s*"",\s*0ULL\s*\}')
        assert len(needle.findall(body))==1
        (d/"cmdline_kunit_body.inc").write_bytes(needle.sub(b'{ "0", "", 1ULL }',body,count=1))
        wrong=build("wrong-expected",True,["-O2"]);q=subprocess.run([str(wrong),*map(str,libs(True,0))],capture_output=True)
        assert q.returncode==1 and q.stdout.rstrip().endswith(expected[:-1]+b"1") and b"assertion failed" in q.stderr
        report={"schema":"hepta-cmdline-original-kunit-literal-host-v1","status":"PASS","fixed_candidate":lock["fixed_candidate"],"linux_commit":lock["linux_commit"],"lock_sha256":lock_sha,"existing_input_file_count":49,"new_original_input_file_count":5,"host_adapter_sha256":sha(HOST.read_bytes()),"compiler_sha256":COMPILER_SHA,"original_kunit_body_sha256":sha(body),"original_kunit_body_bytes":len(body),"original_registered_bodies":9,"executed_original_bodies":["cmdline_test_noint","cmdline_test_lead_int","cmdline_test_tail_int","cmdline_test_range","cmdline_test_range_overflow","cmdline_test_next_arg_quoted_value","cmdline_test_next_arg_bare_quote_regression","cmdline_test_next_arg_mixed_tokens","cmdline_test_memparse"],"random_replacement":"Each of the original two random-u8 bodies is actually rerun for every fixed byte 0..255, deterministic host shim, not kernel randomness.","calls_per_profile":{"get_option":8208,"get_options":54,"next_arg":7,"memparse":30},"assertions_per_profile":16911,"original_C_calls":8299*3,"native_calls":8299*3,"graphs":[g["record"] for g in graphs],"profiles":profiles,"wrong_expected":{"exit":q.returncode,"failed_assertions":1,"stdout_sha256":sha(q.stdout),"stderr_sha256":sha(q.stderr)},"scope":"Exact original body bytes and expected arrays on in-memory literals with host assertion, array extent and deterministic random-byte shims. Three independently built prior C source-extraction profiles and exact three ordinary native graphs, locally loaded by exact typed names. No boot/configuration application, real devices, stock KUnit, kernel runtime, or production replacement. Host-wrapper UBSan does not instrument HIA or original C libraries.","stock_KUnit":"NOT_RUN","full_linux":"HOLD"}
        args.report.parent.mkdir(parents=True,exist_ok=True);args.report.write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
        print(json.dumps({"status":"PASS","original_C_calls":8299*3,"native_calls":8299*3,"assertions_per_profile":16911,"transcript_sha256":sha(baseline)}))

if __name__=="__main__":main()
