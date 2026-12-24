#!/usr/bin/env python3
"""Original four copied linear-range numerical test bodies on admitted external ABI."""
import argparse, hashlib, json, os, subprocess, sys
from pathlib import Path
import linux_linear_ranges_kunit_native_v1 as orig

ROOT=Path(__file__).resolve().parents[1]
PINS={
 "validation/native-linux-linear-ranges-kunit-v1-20261224/report.json":"122bc75bebb47e20d65599586493580b355993816e600cc29e87aeff0d6cd868",
 "docs/evidence/native-linux-ordinary-admitted-scalar-c-abi-v14-20261224.json":"24e7983bece871becceae2d0959af8ed2e03b0621a541cf71ec76bfb82215f9e",
 "docs/evidence/native-linux-ordinary-combined-scalar-alternate-v14-20261224.json":"64a7d389a98d8916a3b7e30411379dd41174d3d8c538581f1e14b2d5b3c506f8"}
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def main():
    assert __debug__
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--alternate-output",type=Path,required=True);p.add_argument("--output",type=Path,required=True);a=p.parse_args()
    out=a.output.resolve();alt=a.alternate_output.resolve();assert not out.exists() and not out.is_relative_to(ROOT)
    prior,admitted,alternate=[json.loads(b) for name,h in PINS.items() if (b:=(ROOT/name).read_bytes()) and orig.sha(b)==h]
    header=ROOT/"compatibility/ordinary_admitted_scalar_v14.h";assert ident(header.read_bytes())==admitted["header"]
    host=orig.HOST.read_bytes();assert orig.sha(host)==prior["host_adapter_sha256"]
    test,impl,hdr=(orig.original(k) for k in ("test","impl","header"))
    body=test[test.index(b"#define RANGE1_MIN 10"):test.index(b"static struct kunit_case range_test_cases[] = {")];assert orig.sha(body)==prior["original_kunit_body_sha256"]
    arr=[]
    for name in (b"linear_range_get_value_array",b"linear_range_get_selector_low_array"):
        i=impl.index(b"int "+name+b"(");arr.append(impl[i:impl.index(b"\n}",i)+2])
    arrays=b"\n".join(arr)+b"\n";assert orig.sha(arrays)==prior["exact_original_two_array_loops_sha256"]
    r1=(orig.ROUND/"round.inc").read_bytes();r2=(orig.ROUND/"round_alias.inc").read_bytes();assert orig.sha(r1)=="c0ee4615033348a7a630fdbeb9be51e18a7b5567c69a427eaca7f7b6e8df0b1e" and orig.sha(r2)=="39fcc528424348215e6dabdc4684c1c53497725d63e28d81f5dcfd083bf9500c"
    s=os.statvfs(out.parent);assert s.f_bavail*s.f_frsize>5*(1<<30)+16*(1<<20) and s.f_favail>71000
    # Validate all four library pairs before staging.
    for name,d in alternate["positive"].items():
        for f,key in (("ordinary_math_v15.so","math"),("ordinary_scalar_extension_v1.so","extension")):assert ident((alt/name/f).read_bytes())==d[key]
    out.mkdir();inc=out/"linux";inc.mkdir()
    for name,data in {"types.h":b"#include <stdbool.h>\n#include <stddef.h>\n","errno.h":b"#define EINVAL 22\n","export.h":b"#define EXPORT_SYMBOL_GPL(x)\n","module.h":b"#define MODULE_DESCRIPTION(x)\n#define MODULE_LICENSE(x)\n","kernel.h":r1+r2,"linear_range.h":hdr}.items():(inc/name).write_bytes(data)
    for n,b in (("host.c",host),("original.c",impl),("linear_array_body.inc",arrays),("linear_kunit_body.inc",body)):(out/n).write_bytes(b)
    report=dict(status="FAIL",scope="ordinary copied numerical KUnit bodies, exact C array traversal, admitted scalar providers only",whole_linux_acceptance="HOLD",production_changed=False,actual_kernel_kunit_runtime=False,original_pins=PINS,header=ident(header.read_bytes()),original_body=ident(body),array_body=ident(arrays),profiles={},commands={})
    e={k:v for k,v in os.environ.items() if not k.startswith("LD_")};e["LC_ALL"]="C"
    def run(name,args,expected=0):
        q=subprocess.run(list(map(str,args)),cwd=out,env=e,capture_output=True,timeout=120)
        (out/(name+".stdout")).write_bytes(q.stdout);(out/(name+".stderr")).write_bytes(q.stderr)
        report["commands"][name]=dict(exit=q.returncode,stdout=ident(q.stdout),stderr=ident(q.stderr));assert q.returncode==expected,(name,q.stderr);return q
    flags=["gcc","-std=gnu11","-fno-builtin","-I.","-ffile-prefix-map="+str(out)+"=.","-ffile-prefix-map="+str(ROOT)+"=heptakernel-source"]
    expected=prior["profiles"][0]["transcript_sha256"]
    try:
        for mode,fl in (("O0",["-O0"]),("O2",["-O2"]),("UBSan",["-O2","-fsanitize=undefined","-fno-sanitize-recover=all"])):
            name="original-"+mode;run(name+"-compile",flags+fl+["-DHOST_NATIVE=0","host.c","original.c","-o",name]);z=run(name,["./"+name]);assert orig.sha(z.stdout)==expected and not z.stderr
            report["profiles"][name]=dict(actual_api_calls=28,assertions=69,native_calls=0,transcript_sha256=orig.sha(z.stdout))
        for name,d in alternate["positive"].items():
            stage=out/name;stage.mkdir()
            for fn in ("ordinary_math_v15.so","ordinary_scalar_extension_v1.so"):(stage/fn).write_bytes((alt/name/fn).read_bytes())
            for mode,fl in (("O0",["-O0"]),("O2",["-O2"]),("host-UBSan",["-O2","-fsanitize=undefined","-fno-sanitize-recover=all"])):
                tag=name+"-"+mode;exe=stage/mode
                run(tag+"-compile",flags+fl+["-DHOST_NATIVE=1","-include",header,"host.c","-L"+str(stage),"-Wl,-z,now","-Wl,-z,relro","-Wl,-rpath,$ORIGIN","-l:ordinary_scalar_extension_v1.so","-l:ordinary_math_v15.so","-o",exe])
                sy=run(tag+"-symbols",["readelf","-W","--dyn-syms",exe]);names={f[-1] for l in sy.stdout.decode().splitlines() if len(f:=l.split())>=8 and f[-2]=="UND" and f[-1].startswith("native_linux_")};assert names==set(orig.EXPORTS)
                rel=run(tag+"-relocs",["readelf","-Wr",exe]);assert sum(b"R_X86_64_JUMP_SLOT" in l and b"native_linux_" in l for l in rel.stdout.splitlines())==4
                z=run(tag,[exe]);assert orig.sha(z.stdout)==expected and z.stderr==b"NATIVE_CALLS 9 15 7 1\n"
                report["profiles"][tag]=dict(actual_api_calls=28,assertions=69,native_calls=32,native_symbols=sorted(names),jump_slots=4,transcript_sha256=orig.sha(z.stdout),consumer=ident(exe.read_bytes()))
        first=next(iter(alternate["positive"]));stage=out/first
        needle=b"KUNIT_EXPECT_EQ(test, (int)RANGE_NUM_VALS, ret);";assert body.count(needle)==1
        (out/"linear_kunit_body.inc").write_bytes(body.replace(needle,b"KUNIT_EXPECT_EQ(test, (int)RANGE_NUM_VALS + 1, ret);",1))
        bad=stage/"wrong-expected";run("wrong-compile",flags+["-O2","-DHOST_NATIVE=1","-include",header,"host.c","-L"+str(stage),"-Wl,-rpath,$ORIGIN","-l:ordinary_scalar_extension_v1.so","-l:ordinary_math_v15.so","-o",bad])
        z=run("wrong-expected",[bad],1);assert z.stdout.rstrip().endswith(b"SUMMARY 28 69 1") and b"assertion failed" in z.stderr
        (out/"linear_kunit_body.inc").write_bytes(body)
        report.update(status="PASS",original_bodies=4,actual_native_calls=384,actual_original_c_calls=84,wrong_expected_failed_assertions=1)
    finally:(out/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    print(json.dumps({k:report[k] for k in ("status","original_bodies","actual_native_calls","actual_original_c_calls")}))
if __name__=="__main__":main()
