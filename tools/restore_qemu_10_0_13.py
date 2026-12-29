#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Restore the retained QEMU 10.0.13 x86 test binary in a private directory."""
from __future__ import annotations
import argparse, hashlib, json, os, re, shutil, subprocess, sys, urllib.request
from pathlib import Path

SCHEMA = "heptakernel.private-qemu-10.0.13.v1"
BINARY_SHA256 = "d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067"
PACKAGES = (
 ("q/qemu/qemu-system-x86_10.0.13+ds-0+deb13u1_amd64.deb",10278596,"5e841d0723a657fd8bc2e9e1a085d24f47fcb3e4a0f94762e6c38b429f22fbb1"),
 ("q/qemu/qemu-system-common_10.0.13+ds-0+deb13u1_amd64.deb",1000628,"3a99dc23c42c66bb7e96dc1f2ba12b1797d154a472fbdb1cfcd822d9fb69e85b"),
 ("q/qemu/qemu-system-data_10.0.13+ds-0+deb13u1_all.deb",2144176,"a0e03c526cc09d4c2ab20aa19a8c12e916cdc49a170acb16a6563c28f70eafd3"),
 ("s/seabios/seabios_1.16.3-2_all.deb",163272,"2b590534250b940f43222eeab9a8f57f337a9d9a73fc412a43ab8cd07a7e56f6"),
 ("c/capstone/libcapstone5_5.0.7-1~deb13u1_amd64.deb",778216,"775187a7be26bb0b076d1979a02163b943dbc13eb4adb0efc503223a03c75422"),
 ("libj/libjpeg-turbo/libjpeg62-turbo_2.1.5-4_amd64.deb",168152,"5504299ad0e3c0a9ca9f962a68a650a040db52f9f416a109e74df48d55601d3f"),
 ("v/vdeplug4/libvdeplug2t64_4.0.1-5.1+b1_amd64.deb",28456,"01291e2c8e28e91eac6b59c983a3a44e29ad0ddb8622699fbb84cbd5f26334a4"),
 ("libe/libexecs/libexecs1_1.4-2+b2_amd64.deb",7820,"05b578fead365a81141fe834c3b3b6df89d17a050784a237f736489fbd426105"),
)
HOST_DEPENDENCY_PACKAGES = (
 ("liba/libaio/libaio1t64_0.3.113-8+b1_amd64.deb",14888,"490c8a2d116001a5f3b0a6d7a7aabf6a7b629366590dc5c3f75b078e931dd129"),
 ("n/ndctl/libdaxctl1_81-1_amd64.deb",22188,"6296eb5c976743ba0defb7a061ef081238ca072cf569c6bb96fd3f9095c58a30"),
 ("d/device-tree-compiler/libfdt1_1.7.2-2+b1_amd64.deb",19996,"8e37034d7864807ae2063efcc82fc79aad59069546212e6e0908ed67f9f7e107"),
 ("n/ndctl/libndctl6_81-1_amd64.deb",62312,"fe60a05d42e61cb9f49a90b872aa5ca569363b13459ee0d405243c37a7de7c93"),
 ("p/pmdk/libpmem1_1.13.1-1.1+b1_amd64.deb",91708,"7d972d6958e915ce602e4b90debc6b4b91a01dfea1fe003d0b013756e7d9d863"),
 ("libs/libslirp/libslirp0_4.8.0-1+deb13u1_amd64.deb",66544,"6125698173f8be0d0de01ff897a0df3c5e50fb09f70238b26dd6574aaa0934e1"),
 ("libu/liburing/liburing2_2.9-1_amd64.deb",26448,"4b589c00c7a51172aace2cb2fb3d3ff32daf86c644023126dcfcaa840cc941ea"),
)
LAUNCHER = """#!/usr/bin/python3
import os,sys
from pathlib import Path
root=Path(__file__).resolve().parent
private=root/"root"
env=dict(os.environ)
env["LD_LIBRARY_PATH"]=str(private/"usr/lib/x86_64-linux-gnu")
env["QEMU_MODULE_DIR"]=str(private/"usr/lib/x86_64-linux-gnu/qemu")
binary=private/"usr/bin/qemu-system-x86_64"
os.execve(str(binary),[str(binary),"-L",str(root/"firmware"),*sys.argv[1:]],env)
"""

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def identity(path):
    path=Path(path).resolve(strict=True); raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw))

def save(path,value):
    path.write_text(json.dumps(value,indent=2,sort_keys=True)+"\n")

def payload(root):
    rows={}
    for base in ("root","packages","firmware"):
        for path in sorted((root/base).rglob("*")):
            name=str(path.relative_to(root))
            if path.is_symlink():
                rows[name]=dict(type="symlink",target=os.readlink(path))
            elif path.is_file():
                raw=path.read_bytes()
                rows[name]=dict(type="file",bytes=len(raw),sha256=sha(raw),mode=path.stat().st_mode&0o777)
    path=root/"qemu-system-x86_64";raw=path.read_bytes()
    rows[path.name]=dict(type="file",bytes=len(raw),sha256=sha(raw),mode=path.stat().st_mode&0o777)
    return rows

def command(root,name,argv,env=None):
    argv=[str(x) for x in argv]
    r=subprocess.run(argv,stdin=subprocess.DEVNULL,capture_output=True,env=env,timeout=120)
    (root/(name+".stdout")).write_bytes(r.stdout);(root/(name+".stderr")).write_bytes(r.stderr)
    row=dict(argv=argv,exit_code=r.returncode,stdout=identity(root/(name+".stdout")),
             stderr=identity(root/(name+".stderr")))
    save(root/(name+".command.json"),row)
    if r.returncode:raise RuntimeError((name,r.returncode,r.stderr.decode(errors="replace")))
    return r.stdout,row

def package_specifications(with_host_dependencies):
    if type(with_host_dependencies) is not bool:
        raise ValueError("host dependency selection must be boolean")
    return PACKAGES + (HOST_DEPENDENCY_PACKAGES if with_host_dependencies else ())

def restore(output,cache,with_host_dependencies=False):
    output.mkdir(parents=True,exist_ok=False)
    (output/"packages").mkdir();private=output/"root";private.mkdir()
    report=dict(schema=SCHEMA,status="FAIL",output=str(output),packages=[],
                with_host_dependencies=with_host_dependencies,
                global_installation_changed=False,guest_executions=0,
                scope="private x86 PC/Q35 nodefaults test launcher",
                system_library_dependencies_retained_by_identity=True)
    try:
        report["source"]=identity(__file__)
        report["tools"]={name:identity(shutil.which(name)) for name in ("dpkg-deb","ldd")}
        report["tools"]["python"]=identity(sys.executable)
        for index,(suffix,size,digest) in enumerate(package_specifications(with_host_dependencies)):
            url="https://deb.debian.org/debian/pool/main/"+suffix;name=Path(suffix).name
            cached=cache/name if cache else None
            if cached is not None and cached.is_file():
                raw=cached.read_bytes();acquisition="verified local package cache"
            else:
                with urllib.request.urlopen(url,timeout=45) as response:raw=response.read()
                acquisition="official Debian HTTPS package"
            if len(raw)!=size or sha(raw)!=digest:raise ValueError(("package identity mismatch",name))
            target=output/"packages"/name;target.write_bytes(raw)
            _,receipt=command(output,"extract-"+str(index),[report["tools"]["dpkg-deb"]["path"],"-x",target,private])
            report["packages"].append(dict(name=name,url=url,bytes=size,sha256=digest,
                                           acquisition=acquisition,extraction=receipt))
        binary=private/"usr/bin/qemu-system-x86_64"
        if sha(binary.read_bytes())!=BINARY_SHA256:raise ValueError("QEMU differs from retained test pin")
        firmware=output/"firmware";firmware.mkdir()
        for folder in (private/"usr/share/qemu",private/"usr/share/seabios"):
            for source in sorted(folder.iterdir()):
                if not source.is_file():continue
                if not source.resolve().is_relative_to(private):
                    raise ValueError(("firmware escapes private package tree",str(source)))
                target=firmware/source.name
                if target.exists():
                    if target.read_bytes()!=source.read_bytes():raise ValueError(("firmware conflict",source.name))
                else:target.symlink_to(os.path.relpath(source,firmware))
        launcher=output/"qemu-system-x86_64";launcher.write_text(LAUNCHER);launcher.chmod(0o755)
        env=dict(os.environ,LD_LIBRARY_PATH=str(private/"usr/lib/x86_64-linux-gnu"))
        raw,dep_command=command(output,"dependencies",[report["tools"]["ldd"]["path"],binary],env)
        dep_text=raw.decode()
        if "not found" in dep_text:raise ValueError(("unresolved shared library",dep_text))
        libraries=sorted(set(re.findall(r"(/[^\s()]+)\s+\(",dep_text)))
        if not libraries:raise ValueError("ldd did not report dependency identities")
        report["shared_libraries"]=[identity(path) for path in libraries]
        version,version_command=command(output,"version",[launcher,"--version"])
        if b"10.0.13 (Debian 1:10.0.13+ds-0+deb13u1)" not in version:
            raise ValueError(("unexpected QEMU version",version))
        report.update(binary=identity(binary),launcher=identity(launcher),payload=payload(output),
                      version=version.decode(),version_command=version_command,
                      dependency_command=dep_command,status="PASS")
    except BaseException as error:
        report["error"]=repr(error);raise
    finally:save(output/"report.json",report)
    return report

def verify(output):
    report=json.loads((output/"report.json").read_text())
    if report["schema"]!=SCHEMA or report["status"]!="PASS":raise ValueError("restoration report is not PASS")
    if report["binary"]["sha256"]!=BINARY_SHA256:raise ValueError("QEMU pin changed")
    if identity(output/"root/usr/bin/qemu-system-x86_64")!=report["binary"]:raise ValueError("QEMU changed")
    if identity(output/"qemu-system-x86_64")!=report["launcher"]:raise ValueError("launcher changed")
    if (output/"qemu-system-x86_64").read_bytes()!=LAUNCHER.encode():raise ValueError("launcher differs from source")
    if payload(output)!=report["payload"]:raise ValueError("private payload changed")
    for row in report["shared_libraries"]:
        if identity(row["path"])!=row:raise ValueError(("shared library changed",row["path"]))
    for suffix,size,digest in package_specifications(report.get("with_host_dependencies",False)):
        raw=(output/"packages"/Path(suffix).name).read_bytes()
        if len(raw)!=size or sha(raw)!=digest:raise ValueError(("package changed",suffix))
    return dict(schema=SCHEMA+".readback",status="PASS",binary=report["binary"],
                payload_entries_checked=len(report["payload"]),
                shared_libraries_checked=len(report["shared_libraries"]),new_guest_executions=0)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    selection=parser.add_mutually_exclusive_group(required=True)
    selection.add_argument("--output",type=Path);selection.add_argument("--verify-only",type=Path)
    parser.add_argument("--package-cache",type=Path)
    parser.add_argument("--with-host-dependencies",action="store_true",
                        help="Restore seven pinned libraries missing from minimal Debian hosts")
    args=parser.parse_args()
    if args.verify_only:
        if args.package_cache or args.with_host_dependencies:
            parser.error("package selection belongs to restoration; verification uses the saved selection")
        result=verify(args.verify_only.resolve())
    else:
        result=restore(args.output.resolve(),args.package_cache.resolve() if args.package_cache else None,
                       args.with_host_dependencies)
        save(args.output.resolve()/"readback.json",verify(args.output.resolve()))
        result={key:result[key] for key in ("schema","status","binary","launcher","scope")}
    print(json.dumps(result,sort_keys=True))

if __name__=="__main__":main()
