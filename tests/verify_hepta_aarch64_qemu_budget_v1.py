#!/usr/bin/env python3
"""Verify official Bookworm metadata and measured current-host lower bound; no emulator execution."""
import argparse
import hashlib
import json
import lzma
from pathlib import Path
import re
import subprocess as S
import tarfile

BUDGET=15*1024**2
EXPECTED_INDEX="9e0b5aabb2465b3d2e7a7fe27f9913846277833f7a2826e7767acccff5b588c5"
EXPECTED_CAPSTONE="41277f0388184f6e3b9fc02eda3184afbc999314b25b77ed75e8049428bdfe5e"
EXPECTED_QEMU="02a7d6a2675a12dd7fdd474924295552470c0c933e0b543975887f493a84219f"


def identity(path):
    b=path.read_bytes()
    return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}


def entries(raw):
    result={}
    for s in lzma.decompress(raw).decode().split("\n\n"):
        d={l.split(": ",1)[0]:l.split(": ",1)[1] for l in s.splitlines()
           if ": " in l and not l.startswith(" ")}
        if "Package" in d:result[d["Package"]]=d
    return result


def main():
    p=argparse.ArgumentParser()
    p.add_argument("--metadata",type=Path,required=True)
    p.add_argument("--out",type=Path,required=True)
    a=p.parse_args();d=a.metadata.resolve();out=a.out.resolve();out.mkdir()
    auth=out/"InRelease.authenticated"
    keyring=Path("/usr/share/keyrings/debian-archive-keyring.pgp")
    res=S.run(["sqv","--keyring",str(keyring),"--cleartext","--output",str(auth),str(d/"InRelease")],
              capture_output=True,check=True)
    # Actual keyring verification, not just checking a package checksum.
    text=auth.read_text()
    m=re.search(r"^ ([0-9a-f]{64})\s+(\d+)\s+main/binary-amd64/Packages.xz$",text.split("SHA256:\n",1)[1],re.M)
    raw=(d/"Packages.xz").read_bytes()
    assert m and int(m[2])==len(raw) and m[1]==EXPECTED_INDEX==hashlib.sha256(raw).hexdigest()
    pkgs=entries(raw);q=pkgs["qemu-user"];cap=pkgs["libcapstone4"]
    assert q["SHA256"]==EXPECTED_QEMU and cap["SHA256"]==EXPECTED_CAPSTONE
    assert identity(d/"libcapstone4.deb")=={"bytes":int(cap["Size"]),"sha256":EXPECTED_CAPSTONE}
    proc=S.Popen(["dpkg-deb","--fsys-tarfile",str(d/"libcapstone4.deb")],stdout=S.PIPE)
    capfile=None
    with tarfile.open(fileobj=proc.stdout,mode="r|*") as t:
        for m in t:
            if m.name=="./usr/lib/x86_64-linux-gnu/libcapstone.so.4":
                assert m.isfile()
                f=t.extractfile(m);capfile={"bytes":m.size,"sha256":hashlib.file_digest(f,"sha256").hexdigest()}
    proc.stdout.close();assert proc.wait()==0 and capfile and capfile["bytes"]==6663072
    # Known current-host dependency subset of the signed qemu-user metadata.
    # LD dependencies of those libraries are measured and deduplicated by real
    # file, including loader. No candidate emulator is installed or executed.
    names=["libc.so.6","libgcc_s.so.1","libglib-2.0.so.0","libgnutls.so.30","libnuma.so.1","libz.so.1"]
    seen=set()
    for n in names:
        f=Path("/lib/x86_64-linux-gnu")/n
        assert f.is_file()
        seen.add(f.resolve())
        outld=S.check_output(["ldd",str(f)],text=True)
        for x in re.findall(r"(/[^\s()]+)\s*\(",outld):
            p=Path(x)
            if p.is_file():seen.add(p.resolve())
    deps=[{"name":p.name,**identity(p)} for p in sorted(seen)]
    cached=sum(n["bytes"] for n in deps)
    lower=cached+capfile["bytes"]
    assert len(deps)==18 and cached==13214224 and lower>BUDGET
    pick=lambda r:{k:r.get(k) for k in ("Package","Version","Architecture","Depends","Installed-Size","Filename","Size","SHA256")}
    receipt={"status":"HOLD_DYNAMIC_QEMU_CURRENT_HOST_DEPENDENCY_SUBSET_EXCEEDS_BUDGET",
             "official_metadata_base":"https://deb.debian.org/debian/dists/bookworm/",
             "archive_keyring":identity(keyring),"actual_signature_fingerprints":res.stdout.decode().split(),
             "signed_index":identity(d/"InRelease"),"authenticated_release":identity(auth),
             "packages_xz":identity(d/"Packages.xz"),"qemu_user_official_package":pick(q),
             "capstone_official_package":pick(cap),"capstone_library_member":capfile,
             "actual_current_host_dependency_subset":deps,"actual_current_host_dependency_subset_bytes":cached,
             "lower_bound_without_emulator_or_uring_bytes":lower,"budget":BUDGET,
             "qemu_binary_retrieved":False,"qemu_execution_attempted":False,
             "scope":"candidate dynamic Debian Bookworm on the measured current Trixie host only; not a proof of impossibility for every alternate full dependency root. Previously pinned static QEMU HOLD unchanged."}
    (out/"receipt.json").write_text(json.dumps(receipt,sort_keys=True,indent=2)+"\n")
    print(json.dumps({"lower_bound":lower,"budget":BUDGET,"status":receipt["status"]}))

if __name__=="__main__":main()
