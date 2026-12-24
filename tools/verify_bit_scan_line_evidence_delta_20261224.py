#!/usr/bin/env python3
"""Additive identity ledger following the immutable 54-receipt anchor."""
import argparse
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify_bit_scan_line_evidence_ledger as prior

BASE = "36a41a102dca1a2c405cb139b2370090612e6914"
ANCHOR = "4993a947fbd6f01e9012d728ee7304034c611264"
COMMIT = "801057039b7e9c309cfdd40bdedf0e4898d8e7cd"
LEDGER = "docs/evidence/bit-scan-line-evidence-ledger-20261224.json"


def identity(tree, path):
    oid = prior.git("rev-parse", f"{tree}:{path}").decode().strip()
    body = prior.git("cat-file", "blob", oid)
    assert hashlib.sha1(b"blob " + str(len(body)).encode() + b"\0" + body).hexdigest() == oid
    return dict(path=path, git_blob=oid, sha256=hashlib.sha256(body).hexdigest(), bytes=len(body)), body


def generate():
    for tree in (BASE, ANCHOR):
        assert prior.git("cat-file", "-t", tree).strip() == b"tree"
    old, raw = identity(BASE, LEDGER)
    assert json.loads(raw)["receipt_count"] == 54
    # The previous anchor ledger must be exactly the independent existing generator's output.
    assert raw == (json.dumps(prior.generate(), sort_keys=True, indent=2)+"\n").encode()
    changed = prior.git("diff", "--name-only", BASE, ANCHOR).decode().splitlines()
    paths = [p for p in changed if p.startswith(("docs/evidence/", "validation/")) and p.endswith(".json")]
    assert len(paths) == 11
    receipts = []
    data = {}
    for path in paths:
        row, body = identity(ANCHOR, path);data[path]=body
        d=json.loads(body)
        row.update(scope=prior.classify(path), receipt_status=d["status"],
                   explicitly_recorded_production_flags={k:d[k] for k in ("production_changed","default_runtime_integrated","full_linux_acceptance","kernel_stack_deployment_qualified") if k in d},
                   stack_records=prior.stack_records(d), actual_protected_host_thread_fields=prior.protected_threads(d), positive_typed_graph_fields=prior.graphs(d),
                   top_level_object_binding_fields=[k for k in ("source_object","source_objects","objects","candidate_binding","candidate","bindings","build","core","provider","provider_abi","typed_abi") if k in d])
        receipts.append(row)
    sources=[]
    for path in changed:
        if path.startswith("src/") and path.endswith(".hepta"):
            row,_=identity(ANCHOR,path)
            row["receipt_sha256_mentions"]=[p for p,body in data.items() if row["sha256"].encode() in body]
            sources.append(row)
    assert len(sources)==13 and all(x["receipt_sha256_mentions"] for x in sources)
    holds=[dict(path=r["path"],receipt_json_path=x["receipt_json_path"],as_recorded=x["as_recorded"]) for r in receipts for x in r["stack_records"] if x["comparison_to_16KiB"]=="HOLD"]
    assert len(holds)==2 and all(x["path"].endswith("native-linux-copied-bitmap-pair-weight-values-v1.json") for x in holds)
    return dict(schema="heptakernel-bit-scan-line-evidence-delta.v1",base_tree=BASE,anchor_tree=ANCHOR,
                anchor_commit=COMMIT,prior_ledger_identity=old,prior_ledger_independently_regenerated=True,
                delta_receipt_count=len(receipts),delta_source_count=len(sources),receipt_rows=receipts,source_rows=sources,
                measured_stack_holds=holds,whole_linux_acceptance="HOLD",production_switch_claimed=False,
                scope="Only added/changed receipt and native source identities since the previous ledger publication; no re-execution or disjoint whole-Linux coverage claim.")


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--verify",type=Path);a=p.parse_args()
    assert __debug__
    raw=(json.dumps(generate(),sort_keys=True,indent=2)+"\n").encode()
    if a.verify:
        assert a.verify.read_bytes()==raw,"delta ledger does not match anchor receipts"
        print("PASS exact original 54-receipt ledger plus 11-receipt additive delta")
    else:sys.stdout.buffer.write(raw)


if __name__=="__main__":main()
