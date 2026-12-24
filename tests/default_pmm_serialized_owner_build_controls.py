#!/usr/bin/env python3
"""Actual Make entry negative controls for source/qualified tool/ELF closure."""
import argparse,hashlib,json,shutil,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import default_pmm_serialized_owner_v1 as owner
from virtio_blk_legacy_support import elf
def main():
    assert __debug__
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--output",type=Path,required=True);p.add_argument("--build",type=Path,required=True);p.add_argument("--core",type=Path,required=True);p.add_argument("--kernel",type=Path,required=True);a=p.parse_args()
    out=a.output.resolve();assert out==a.output and not out.is_relative_to(ROOT);out.mkdir()
    lock=owner.source();owner.verify(a.build,lock)
    rows=[]
    def invoke(label,cwd,command,expected,needle=None):
        r=subprocess.run(command,cwd=cwd,capture_output=True,timeout=90);(out/(label+".stdout")).write_bytes(r.stdout);(out/(label+".stderr")).write_bytes(r.stderr)
        assert r.returncode==expected,(label,r.returncode)
        if needle:assert needle.encode() in r.stderr,(label,r.stderr[-400:])
        rows.append(dict(label=label,exit=r.returncode,expected_diagnostic=needle,stdout_sha256=hashlib.sha256(r.stdout).hexdigest(),stderr_sha256=hashlib.sha256(r.stderr).hexdigest()))
    target="build-default-pmm-serialized-owner-v1"
    invoke("wrong-core",ROOT,["make",target,"DEFAULT_PMM_OWNER_OUTPUT="+str(out/"wrong-core-out"),"DEFAULT_PMM_OWNER_CORE_COMPILER=/bin/true","DEFAULT_PMM_OWNER_KERNEL_COMPILER_DIR="+str(a.kernel)],2,"wrong core compiler")
    assert not (out/"wrong-core-out").exists()
    wrong=out/"wrong-kernel";wrong.mkdir();shutil.copyfile("/bin/true",wrong/"compiler-rebuilt-2")
    invoke("wrong-kernel",ROOT,["make",target,"DEFAULT_PMM_OWNER_OUTPUT="+str(out/"wrong-kernel-out"),"DEFAULT_PMM_OWNER_CORE_COMPILER="+str(a.core),"DEFAULT_PMM_OWNER_KERNEL_COMPILER_DIR="+str(wrong)],2,"wrong kernel compiler")
    assert not (out/"wrong-kernel-out").exists()
    invoke("output-exists",ROOT,["make",target,"DEFAULT_PMM_OWNER_OUTPUT="+str(a.build),"DEFAULT_PMM_OWNER_CORE_COMPILER="+str(a.core),"DEFAULT_PMM_OWNER_KERNEL_COMPILER_DIR="+str(a.kernel)],2,"output must be fresh")
    target="verify-default-pmm-serialized-owner-v1"
    for name in ("missing-object","native-text-mutation","wrapper-call-mutation","extra-file","missing-manifest"):
        d=out/name;shutil.copytree(a.build,d)
        if name=="missing-object":(d/"lock.o").unlink();needle="bad or missing output roster"
        elif name=="extra-file":(d/"extra").write_text("extra");needle="bad or missing output roster"
        elif name=="missing-manifest":(d/"manifest.json").unlink();needle="bad or missing output roster"
        else:
            file=d/("kernel.o" if name=="native-text-mutation" else "wrapper.so")
            raw=bytearray(file.read_bytes());e=elf(raw);t=e["sections"][".text"]
            i=t["offset"] if name=="native-text-mutation" else t["offset"]+e["symbols"]["default_pmm_core_call"]["value"]-t["address"]
            raw[i]^=1;file.write_bytes(raw);needle="output identity mismatch: "+file.name
        invoke(name,ROOT,["make",target,"DEFAULT_PMM_OWNER_OUTPUT="+str(d)],2,needle)
    # Use exactly the same Make fragment and frozen source roster in the
    # private isolated source tree; don't modify the original checkout.
    shadow=out/"shadow";shadow.mkdir()
    for n in (*owner.SOURCE_PATHS,owner.LOCK):
        d=shadow/n;d.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(ROOT/n,d)
    cmd=["make","-f","tools/default_pmm_serialized_owner_v1.mk","check-default-pmm-serialized-owner-v1-source"]
    invoke("shadow-source",shadow,cmd,0)
    f=shadow/"src/default_pmm_serial_owner_v1.hepta";raw=f.read_bytes();f.write_bytes(raw+b"\n")
    invoke("source-mutation",shadow,cmd,2,"source mismatch: src/default_pmm_serial_owner_v1.hepta")
    f.write_bytes(raw);(shadow/"arch/x86_64/default_pmm_serialized_entry_v1.S").unlink()
    invoke("source-missing",shadow,cmd,2,"missing or indirect file: default_pmm_serialized_entry_v1.S")
    owner.verify(a.build,lock);assert owner.source()==lock
    report=dict(status="PASS",controls=rows,source_and_positive_unchanged=True,default_runtime_integrated=False)
    (out/"report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n");print(json.dumps(report))
if __name__=="__main__":main()
