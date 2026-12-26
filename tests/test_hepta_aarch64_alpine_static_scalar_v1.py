#!/usr/bin/env python3
"""Signed single-target Alpine static QEMU, bounded anonymous A64 scalar execution."""
import argparse
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess as S
import tarfile
import tempfile
import zlib

BUDGET=15*1024**2
QEMU_APK="qemu-aarch64-10.0.0-r1.apk"
KEY="alpine-devel@lists.alpinelinux.org-6165ee59.rsa.pub"
PINS={
 "APKINDEX.tar.gz":"15d22d91f15ec6cbc53bf59343918757a648737d5cae211027fcc5dea48b1304",
 KEY:"207e4696d3c05f7cb05966aee557307151f1f00217af4143c1bcaf33b8df733f",
 QEMU_APK:"fa01387c0f996e4f158831ecdcb5116ddd8e5baea18a96da246b30dbe38eba10"}
PRIOR="fa8ccfe40a59f421714e35599fe917ac7585fd9d2faaced0b5cbc6347adc7883"


def ident(b):
    return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),
            "git_blob_sha1":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}


def run(*args,**kw):return S.run([str(x) for x in args],check=True,capture_output=True,**kw).stdout


def guard(d):
    sz=sum(p.stat().st_size for p in d.rglob("*") if p.is_file())
    st=os.statvfs(d)
    assert st.f_bavail*st.f_frsize>=5.3*1024**3 and st.f_favail>=70000 and sz<=BUDGET
    return sz


def streams(b):
    result=[];rest=b
    while rest:
        decoder=zlib.decompressobj(31);out=decoder.decompress(rest)+decoder.flush()
        assert decoder.eof and decoder.unused_data!=rest
        result.append((rest[:len(rest)-len(decoder.unused_data)],out));rest=decoder.unused_data
    return result


def files(b):
    with tarfile.open(fileobj=io.BytesIO(b),mode="r:",ignore_zeros=True) as t:
        members=t.getmembers()
        assert len({m.name for m in members})==len(members)
        assert all(m.isfile() or m.isdir() for m in members)
        return {m.name:t.extractfile(m).read() for m in members if m.isfile()}


def rsa_signature(sig,compressed,key,temp,positive=True):
    with tempfile.NamedTemporaryFile(dir=temp,prefix="signature-") as f:
        f.write(sig);f.flush()
        result=S.run(["openssl","dgst","-sha1","-verify",str(key),"-signature",f.name],
                     input=compressed,capture_output=True)
    assert (result.returncode==0 and b"Verified OK" in result.stdout)==positive
    return result.returncode


def signed_verify(package,temp):
    pins={n:ident((package/n).read_bytes()) for n in PINS}
    assert all(pins[n]["sha256"]==s for n,s in PINS.items())
    key=package/KEY
    assert b"(4096 bit)" in run("openssl","pkey","-pubin","-in",key,"-text","-noout")
    idx=streams((package/"APKINDEX.tar.gz").read_bytes());assert len(idx)==2
    sigs=files(idx[0][1]);assert list(sigs)==[".SIGN.RSA."+KEY]
    sig=next(iter(sigs.values()))
    assert rsa_signature(sig,idx[1][0],key,temp)==0
    bad_idx=bytearray(idx[1][0]);bad_idx[-1]^=1
    rejected_index=rsa_signature(sig,bytes(bad_idx),key,temp,False)
    intr=files(idx[1][1]);assert set(intr)=={"APKINDEX","DESCRIPTION"}
    rec=next(x for x in intr["APKINDEX"].decode().split("\n\n") if "\nP:qemu-aarch64\n" in "\n"+x+"\n")
    ind=dict(x.split(":",1) for x in rec.splitlines())
    # Do not retain the 9MB expanded index; the signed compressed index is
    # the recoverable input. Only its exact selected metadata is recorded.
    del idx,intr,bad_idx,sig,sigs
    apk=streams((package/QEMU_APK).read_bytes());assert len(apk)==3
    sigs=files(apk[0][1]);assert list(sigs)==[".SIGN.RSA."+KEY]
    sig=next(iter(sigs.values()))
    assert rsa_signature(sig,apk[1][0],key,temp)==0
    wrong=bytearray(apk[1][0]);wrong[-1]^=1
    rejected_control=rsa_signature(sig,bytes(wrong),key,temp,False)
    meta=files(apk[1][1]);assert list(meta)==[".PKGINFO"]
    txt=meta[".PKGINFO"].decode()
    ctl=dict(x.split(" = ",1) for x in txt.splitlines() if " = " in x and not x.startswith("#"))
    assert not any(x.startswith("depend = ") for x in txt.splitlines())
    assert ctl["arch"]==ind["A"]=="x86_64" and ctl["pkgname"]==ind["P"]=="qemu-aarch64"
    assert ctl["pkgver"]==ind["V"]=="10.0.0-r1" and int(ind["S"])==pins[QEMU_APK]["bytes"]
    assert "D" not in ind and ind["C"]=="Q1"+base64.b64encode(hashlib.sha1(apk[1][0]).digest()).decode()
    expected_hash=hashlib.sha256(apk[2][0]).hexdigest()
    assert ctl["datahash"]==expected_hash
    bad=bytearray(apk[2][0]);bad[-1]^=1
    assert hashlib.sha256(bytes(bad)).hexdigest()!=ctl["datahash"]
    payload=files(apk[2][1]);assert list(payload)==["usr/bin/qemu-aarch64"]
    tool=payload["usr/bin/qemu-aarch64"]
    assert len(tool)==int(ind["I"])==int(ctl["size"])==6088208
    return tool,{"official_files":pins,"signature_algorithm":"APKv2 RSA-SHA1 (official format); signed datahash SHA256",
                 "public_key_source":"https://alpinelinux.org/keys/"+KEY,
                 "official_repository":"https://dl-cdn.alpinelinux.org/alpine/v3.22/community/x86_64/",
                 "index_signature_verified":True,"control_signature_verified":True,
                 "index_entry":{"C":ind["C"],"P":ind["P"],"V":ind["V"],"A":ind["A"],"S":int(ind["S"]),"I":int(ind["I"]),"commit":ind["c"]},
                 "signed_datahash":expected_hash,"declared_dependencies":[],
                 "binary":ident(tool),"actual_negative_signatures":{"altered_index":rejected_index,"altered_control":rejected_control},
                 "altered_data_hash_refused":True}


def main():
    p=argparse.ArgumentParser()
    for n in ("stage","prior-build","prior-receipt","cross-root"):p.add_argument("--"+n,type=Path,required=True)
    p.add_argument("--reuse-verified-extract",action="store_true")
    a=p.parse_args();stage=a.stage.resolve();pack=stage/"package";out=stage/"execution"
    if a.reuse_verified_extract:assert {x.name for x in out.iterdir()}=={"qemu-aarch64"}
    else:out.mkdir()
    prior_raw=a.prior_receipt.read_bytes();assert ident(prior_raw)["sha256"]==PRIOR
    prior=json.loads(prior_raw);src=a.prior_build.resolve();peak=guard(stage)
    # Reverify the complete package and signed index in two independent passes
    # without retaining a second 6MB duplicate executable.
    first,s1=signed_verify(pack,out)
    tool=out/"qemu-aarch64"
    if a.reuse_verified_extract:assert tool.read_bytes()==first
    else:tool.write_bytes(first);tool.chmod(0o755)
    peak=max(peak,guard(stage));binary,s2=signed_verify(pack,out)
    assert s1==s2 and tool.read_bytes()==binary==first
    del first,binary
    hdr=run("readelf","-Wh",tool);segments=run("readelf","-Wl",tool);dynamic=run("readelf","-Wd",tool)
    assert b"ELF64" in hdr and b"X86-64" in hdr and b"little endian" in hdr
    assert b"INTERP" not in segments and b"(NEEDED)" not in dynamic
    assert b"Flags: NOW PIE" in dynamic and b"(RELR)" in dynamic and b"STRSZ" in dynamic
    assert b"DYN (Position-Independent Executable file)" in hdr
    # Package contains one static executable, no ELF interpreter or shared
    # library dependencies. The full recoverable stage is guarded.
    clean={"PATH":"/usr/bin:/bin","LC_ALL":"C","HOME":str(out)}
    ver=run(tool,"--version",env=clean).decode().splitlines()[0];assert "10.0.0" in ver
    # Reuse exact already linked current-main Direct object and C callers.
    positives={}
    for name in ("O0","O2"):
        obj=src/("target_"+name);assert ident(obj.read_bytes())==prior["original_C_profiles"][name]["aarch64_linked_unexecuted"]
        f=out/obj.name;f.write_bytes(obj.read_bytes());f.chmod(0o755)
        positives[name]=f
    core=src/"cold_a/core.o";raw=core.read_bytes();assert ident(raw)==prior["aarch64_object"]
    (out/"core.o").write_bytes(raw)
    c=(src/"reference.c").read_bytes();assert ident(c)==prior["fixture_source"]
    # Wrong expected scalar result, with the original C comparison unmodified.
    before=b"if(anonymous_scalar(rows[i].a,rows[i].b)!=rows[i].want)return 3;"
    after=b"if(anonymous_scalar(rows[i].a,rows[i].b)!=(rows[i].want^(i==0?1ULL:0ULL)))return 3;"
    assert c.count(before)==1
    (out/"negative.c").write_bytes(c.replace(before,after,1))
    cc=a.cross_root.resolve();gcc=cc/"usr/bin/aarch64-linux-gnu-gcc";ld=cc/"usr/bin/aarch64-linux-gnu-ld"
    assert ident(gcc.read_bytes())["sha256"]==prior["cross_compiler"]["sha256"]
    assert ident(ld.read_bytes())["sha256"]==prior["cross_linker"]["sha256"]
    ce=dict(os.environ,LD_LIBRARY_PATH=str(cc/"usr/lib/x86_64-linux-gnu"),
            PATH=str(cc/"usr/bin")+":/usr/bin:/bin")
    run(gcc,"-O2","-DTARGET_LINK","-ffreestanding","-fno-builtin","-fno-stack-protector","-fno-pie",
        "-c",out/"negative.c","-o",out/"negative.o",env=ce)
    run(ld,"-static","-e","_start","-o",out/"target_negative",out/"negative.o",out/"core.o",env=ce)
    assert not run("nm","-u",out/"target_negative").strip()
    peak=max(peak,guard(stage))
    executions=[]
    expected={**{n:(p,0) for n,p in positives.items()},"wrong_HIA_expected":(out/"target_negative",3)}
    for cold in ("a","b"):
        outcomes={}
        for label,(path,rc) in expected.items():
            i=ident(path.read_bytes())
            r=S.run([str(tool),str(path)],capture_output=True,timeout=20,env=clean)
            assert r.returncode==rc and not r.stdout and not r.stderr
            assert ident(path.read_bytes())==i and ident(tool.read_bytes())==s1["binary"]
            outcomes[label]={"binary":i,"exit":r.returncode,"stdout":ident(r.stdout),"stderr":ident(r.stderr),
                             "rows":164 if rc==0 else "first deliberately wrong expected scalar result"}
            peak=max(peak,guard(stage))
        executions.append(outcomes)
    assert executions[0]==executions[1]
    result={"status":"PASS_CURRENT_HOSTED_A64_SCALAR_EMULATED_IN_INDEPENDENT_STATIC_ALPINE_PROFILE",
           "previous_a64_emission_link_receipt":PRIOR,"signed_package":s1,
           "tool_version":ver,"static_ELF64_x86_64":True,"static_PIE_with_internal_dynamic_metadata":True,"ELF_interpreter":None,"DT_NEEDED":[],
           "complete_emulator_runtime_tool_files":1,"actual_qemu_execution_profiles":executions[0],
           "two_fresh_process_replays_identical":True,"target_fixture_original_c_expression_retained":True,
           "same_current_direct_a64_object":ident(raw),"negative_C_source":ident((out/"negative.c").read_bytes()),
           "negative_C_object":ident((out/"negative.o").read_bytes()),
           "previous_pinned_static_and_dynamic_qemu_HOLD_unchanged":True,
           "physical_target_HIA":"HOLD","kernel_disjoint_selfhost_adoption":"HOLD unchanged",
           "target_runtime_kind":"user-mode emulation, not physical hardware",
           "complete_execution_stage_peak_bytes_before_receipt":peak,"budget":BUDGET,
           "scope":"one fixed anonymous u64 scalar Core function; only original C comparison targets and a deliberate wrong expected scalar negative; no actual kernel state or kernel adoption"}
    (out/"receipt.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n");guard(stage)
    print(json.dumps({"status":result["status"],"tool":s1["binary"],"peak":peak,
                      "outcomes":{k:v["exit"] for k,v in executions[0].items()}}))

if __name__=="__main__":main()
