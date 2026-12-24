#!/usr/bin/env python3
"""Second additive identity ledger following the immutable 54+11 receipt anchors."""
import argparse
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify_bit_scan_line_evidence_ledger as prior
import verify_bit_scan_line_evidence_delta_20261224 as delta1

BASE = "79f12e72eec271cc48e79d5ad6df94d275f1c929"
ANCHOR = "8e7175c5fbc1a4785e9cee193b20a5932a88a73d"
COMMIT = "f45175f3b1a52a3376001dd468b8592caa8ec450"
LEDGER = "docs/evidence/bit-scan-line-evidence-delta-20261224.json"


def identity(tree, path):
    oid = prior.git("rev-parse", f"{tree}:{path}").decode().strip()
    body = prior.git("cat-file", "blob", oid)
    assert hashlib.sha1(b"blob " + str(len(body)).encode() + b"\0" + body).hexdigest() == oid
    return dict(path=path, git_blob=oid, sha256=hashlib.sha256(body).hexdigest(), bytes=len(body)), body


def generate():
    for tree in (BASE, ANCHOR):
        assert prior.git("cat-file", "-t", tree).strip() == b"tree"
    old, raw = identity(BASE, LEDGER)
    assert json.loads(raw)["delta_receipt_count"] == 11
    # The previous delta regenerates both anchors exactly.
    assert raw == (json.dumps(delta1.generate(), sort_keys=True, indent=2)+"\n").encode()
    changed = prior.git("diff", "--name-only", BASE, ANCHOR).decode().splitlines()
    paths = [p for p in changed if p.startswith(("docs/evidence/", "validation/")) and p.endswith(".json")]
    assert len(paths) == 7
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
    assert len(sources)==7 and all(x["receipt_sha256_mentions"] for x in sources)
    holds=[dict(path=r["path"],receipt_json_path=x["receipt_json_path"],as_recorded=x["as_recorded"]) for r in receipts for x in r["stack_records"] if x["comparison_to_16KiB"]=="HOLD"]
    assert not holds
    return dict(schema="heptakernel-bit-scan-line-evidence-delta.v2",base_tree=BASE,anchor_tree=ANCHOR,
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
        print("PASS exact original 54-receipt ledger plus 11 and 7 receipt deltas")
    else:sys.stdout.buffer.write(raw)


if __name__=="__main__":main()
