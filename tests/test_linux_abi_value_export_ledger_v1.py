#!/usr/bin/env python3
"""Small read-only ledger gate, not a replacement for native dynamic suites."""
import argparse
import importlib.util
import json
from pathlib import Path
import tempfile
import hashlib
import shutil

def main():
    p=argparse.ArgumentParser()
    for x in ("repo","cold-a","cold-b"):p.add_argument("--"+x,type=Path,required=True)
    a=p.parse_args()
    root=a.repo.resolve();cold_a=a.cold_a.resolve();cold_b=a.cold_b.resolve()
    spec=importlib.util.spec_from_file_location("ledger",root/"tools/verify_linux_abi_value_export_ledger_v1.py")
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
    ledger=mod.build(root,cold_a,cold_b)
    second=mod.build(root,cold_b,cold_a)
    assert ledger==second
    checks={}
    def refuse(fn,expected,label):
        try: fn()
        except ValueError as e:
            if expected not in str(e): raise
            checks[label]=str(e)
        else: raise AssertionError("unexpected acceptance "+label)
    with tempfile.TemporaryDirectory(prefix="abi-ledger-") as tmp:
        tmp=Path(tmp)
        def mirror_provider(label):
            d=tmp/label;d.mkdir()
            for f in cold_a.iterdir():
                if f.is_file(): (d/f.name).symlink_to(f)
            return d
        wrong=mirror_provider("wrong-provider")
        (wrong/"provider.so").unlink()
        first_object=cold_b/"linux_x32_number_v1.o"
        (wrong/"provider.so").symlink_to(first_object)
        refuse(lambda:mod.build(root,wrong,cold_b),"provider identity mismatch","wrong_provider")
        missing=mirror_provider("missing-object")
        (missing/"linux_sysinfo32_large_values_v1.o").unlink()
        refuse(lambda:mod.build(root,missing,cold_b),"object roster mismatch","missing_object")
        swapped=mirror_provider("wrong-object")
        (swapped/"linux_sysinfo32_large_values_v1.o").unlink()
        (swapped/"linux_sysinfo32_large_values_v1.o").symlink_to(first_object)
        refuse(lambda:mod.build(root,swapped,cold_b),"object identity mismatch: linux_sysinfo32_large_values_v1","wrong_object_same_name")
        # Symlink all pinned paths from a temporary fixture, replacing only one.
        metadata=json.loads((root/"compatibility/linux-abi-values-linked-v14-light-source-lock.json").read_bytes())
        fixture=tmp/"repo";fixture.mkdir()
        paths=set(metadata["repository_source_identities"])
        for n in range(9,15):
            prefix=f"compatibility/linux-abi-values-linked-v{n}"+("" if n==9 else "-light")
            paths.update(prefix+x+".json" for x in ("-source-lock","-local-receipt"))
        paths.add("compatibility/linux-sparc32-rlimit-be-link-v1-local-receipt.json")
        for kind in ("termio","statfs"):
            paths.update(f"compatibility/linux-mipsn32-{kind}-reuse-v1-{x}.json" for x in ("local-receipt","source-lock"))
            paths.add(f"tests/test_linux_mipsn32_{kind}_reuse_v1_native.py")
        for path in paths:
            target=fixture/path;target.parent.mkdir(parents=True,exist_ok=True);target.symlink_to(root/path)
        tampered=fixture/"src/linux_x32_number_v1.hepta"
        tampered.unlink();tampered.write_bytes((root/"src/linux_x32_number_v1.hepta").read_bytes()+b"\n")
        refuse(lambda:mod.build(fixture,cold_a,cold_b),"identity mismatch: src/linux_x32_number_v1.hepta","wrong_source")
        tampered.unlink();tampered.symlink_to(root/"src/linux_x32_number_v1.hepta")
        old=fixture/"compatibility/linux-abi-values-linked-v9-local-receipt.json"
        old.unlink();old.write_bytes((root/"compatibility/linux-abi-values-linked-v9-local-receipt.json").read_bytes()+b"\n")
        refuse(lambda:mod.build(fixture,cold_a,cold_b),"identity mismatch: compatibility/linux-abi-values-linked-v9-local-receipt.json","wrong_historical_receipt")
    assert len(checks)==5
    data=(json.dumps(ledger,sort_keys=True,indent=2)+"\n").encode()
    print(json.dumps({"status":"PASS_READONLY_LEDGER_AND_FIVE_REFUSALS","ledger_sha256":hashlib.sha256(data).hexdigest(),"rows":len(ledger["exports"]),"unit_count":len(ledger["units"]),"actual_linked_symbols":ledger["current_provider_symbol_count"],"physical_provider_pairs":ledger["actual_object_pairs_verified"],"repository_identity_count":ledger["repository_identity_count"],"controls":checks,"dynamic_native_suites_reexecuted":0},sort_keys=True,indent=2))
if __name__=="__main__":main()
