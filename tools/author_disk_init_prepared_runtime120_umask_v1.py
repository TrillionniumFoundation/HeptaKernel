#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Deterministic complete-source derivations for fresh120 umask qualification."""
from __future__ import annotations
import argparse,ast,hashlib,json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
if not __debug__:raise SystemExit("Umask source derivation requires assertions")
PINS={"src/x86_vfs_frame_bridge.hepta": "25ffda3eaa5a0b9c55ed7351c58161557cce8decdd1ca2d59026bae5a118bba6", "tests/disk_init_prepared_runtime120_default_observer_helpers_v1.py": "5749936854b3d7332612d54c1ede8b67045ce8caa3bdc9765a1bc035c3f77961", "tests/disk_init_prepared_runtime120_default_observer_v1.py": "193073fe5e0a425c095bf80780b33c24cec9b53b50f2d28b9435c24337c87bca", "tests/disk_init_prepared_shared_vm_guest_reference_v1.py": "901b86587bf0aba62bf4ec1b49e881b3e7f0f643450aa2e135c1b584b4ca086f", "tests/disk_init_umask_runtime109_guest_support_v1.py": "5cb2aa0c81d9bc36ec9ed6bdc9953d815d06666ef521a362bea993897582737c", "tests/test_disk_init_prepared_runtime120_default_vm_reference_v1.py": "412f1b29ae37cddaef5da7390c74cafbd1f405487f12f99b06a23c7db0a0df9f", "tests/test_disk_init_umask_runtime109_v1.py": "018acfd1022f10a48a314413d549888924604c39ce367631d9c76ad26fc53b66", "tools/check_saved_disk_init_prepared_runtime120_default_v1.py": "a04a977e85f9174bf1aef84391358c58930cb49d821da15f076cafb13a4c1325", "tools/run_disk_init_prepared_runtime120_default_guest_v1.py": "d241391318894f71047e2e4dccbd9a1dd06355f499ad09659e608064dc0bc0d0"}
SPEC=ROOT/"compatibility/prepared-runtime120-umask-derivation-v1.json"
SPEC_SHA="f2e9cedc75649dfc89fd022fc6dc17a3d96bb03c5a2def9bce6e480ad78828b1"
sha=lambda raw:hashlib.sha256(raw).hexdigest()
def identity(path):
    path=Path(path);raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw))
def inputs():
    result={}
    for name,wanted in PINS.items():
        p=ROOT/name;assert p==p.resolve(strict=True)
        raw=p.read_bytes();assert sha(raw)==wanted,("unchanged original source",name)
        result[name]=raw.decode()
    assert sha(SPEC.read_bytes())==SPEC_SHA
    spec=json.loads(SPEC.read_bytes())
    assert spec["schema"]=="heptakernel.prepared-runtime120-umask-derivation.v1"
    return result,spec
def extract(source,name):
    tree=ast.parse(source);rows=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name==name]
    assert len(rows)==1
    n=rows[0];return "\n".join(source.splitlines()[n.lineno-1:n.end_lineno])+"\n"
def original(kind):
    sources,spec=inputs();entry=spec["derivations"][kind]
    source=sources[entry["base"]]
    return extract(source,entry["function"]) if entry["function"] is not None else source
def generate(kind):
    sources,spec=inputs();entry=spec["derivations"][kind]
    source=sources[entry["base"]]
    if entry["function"] is not None:source=extract(source,entry["function"])
    for row in entry["patches"]:
        assert type(row["count"]) is int and row["count"]>0
        assert row["old"] and row["new"] and source.count(row["old"])==row["count"]
        source=source.replace(row["old"],row["new"])
    source=entry["prefix"]+source
    ast.parse(source)
    return source,entry["patches"]
def verify(kind,actual):
    wanted,journal=generate(kind);assert actual==wanted,("complete generated source",kind)
    _,spec=inputs();entry=spec["derivations"][kind]
    assert actual.startswith(entry["prefix"])
    recovered=actual[len(entry["prefix"]):]
    for row in reversed(journal):
        assert recovered.count(row["new"])==row["count"]
        recovered=recovered.replace(row["new"],row["old"])
    assert recovered==original(kind),("complete original inverse",kind)
    return dict(status="COMPLETE_INVERSE_PASS",changes=len(journal),
        original_sha256=sha(original(kind).encode()),derived_sha256=sha(actual.encode()))
def check():
    _,spec=inputs();rows={}
    for kind,entry in spec["derivations"].items():
        p=ROOT/entry["output"];rows[kind]=dict(file=identity(p),inverse=verify(kind,p.read_text()))
    return dict(schema="heptakernel.prepared-runtime120-umask-source-binding.v1",
        status="SOURCE_DERIVATION_PASS",original_sources={k:identity(ROOT/k) for k in PINS},
        author=identity(Path(__file__).resolve()),specification=identity(SPEC),generated=rows,
        original_functions_or_globals_replaced=False,new_guest_executions=0)
def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument("--check",action="store_true");args=parser.parse_args()
    assert args.check
    print(json.dumps(check(),sort_keys=True))
if __name__=="__main__":main()
