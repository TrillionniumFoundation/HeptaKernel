#!/usr/bin/env python3
"""Fourth additive identity ledger following immutable 54+11+7+6 receipt anchors."""
import argparse
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify_bit_scan_line_evidence_ledger as prior
import verify_bit_scan_line_evidence_delta3_20261224 as delta3

BASE = "6e0baf0f36b82ac86b135b3516fed6ee37f87eaa"
ANCHOR = "ebf5dd4d5e99f6615c9b3a792c21c3860553e1b1"
COMMIT = "69b1a194ad7760356902517f4412e832d4a7f917"
LEDGER = "docs/evidence/bit-scan-line-evidence-delta3-20261224.json"


def identity(tree, path):
    oid = prior.git("rev-parse", f"{tree}:{path}").decode().strip()
    body = prior.git("cat-file", "blob", oid)
    assert hashlib.sha1(b"blob " + str(len(body)).encode() + b"\0" + body).hexdigest() == oid
    return dict(path=path, git_blob=oid, sha256=hashlib.sha256(body).hexdigest(), bytes=len(body)), body


def generate():
    for tree in (BASE, ANCHOR):
        assert prior.git("cat-file", "-t", tree).strip() == b"tree"
    old, raw = identity(BASE, LEDGER)
    assert json.loads(raw)["delta_receipt_count"] == 6
    # The previous delta regenerates both anchors exactly.
    assert raw == (json.dumps(delta3.generate(), sort_keys=True, indent=2)+"\n").encode()
    changed = prior.git("diff", "--name-only", BASE, ANCHOR).decode().splitlines()
    paths = [p for p in changed if p.startswith(("docs/evidence/", "validation/")) and p.endswith(".json")]
    assert len(paths) == 6
    receipts = []
    data = {}
    for path in paths:
        row, body = identity(ANCHOR, path);data[path]=body
        d=json.loads(body)
        row.update(scope=prior.classify(path), receipt_status=d["status"],
                   explicitly_recorded_production_flags={k:d[k] for k in ("production_changed","default_runtime_integrated","full_linux_acceptance","kernel_stack_deployment_qualified") if k in d},
                   stack_records=prior.stack_records(d), actual_protected_host_thread_fields=prior.protected_threads(d), positive_typed_graph_fields=prior.graphs(d),
                   top_level_object_binding_fields=[k for k in ("source_object","source_objects","objects","candidate_binding","candidate","bindings","build","core","provider","provider_abi","typed_abi") if k in d])
        if "real_i386_c" in d:
            row["actual_original_i386_only"]={n:{k:v[k] for k in ("elf","header","exit","expected_wrong","rows","calls") if k in v} for n,v in d["real_i386_c"].items()}
            row["i386_hia_backend_claimed"]=False
        if "host_mechanical_projection" in d:
            row["host_mechanical_projection"]=d["host_mechanical_projection"]
            row["host_projected_ub_control_count"]=len(d.get("projected_ub_controls",[]))
        receipts.append(row)
    sources=[]
    for path in changed:
        if path.startswith("src/") and path.endswith(".hepta"):
            row,_=identity(ANCHOR,path)
            row["receipt_sha256_mentions"]=[p for p,body in data.items() if row["sha256"].encode() in body]
            sources.append(row)
    assert len(sources)==4 and all(x["receipt_sha256_mentions"] for x in sources)
    holds=[dict(path=r["path"],receipt_json_path=x["receipt_json_path"],as_recorded=x["as_recorded"]) for r in receipts for x in r["stack_records"] if x["comparison_to_16KiB"]=="HOLD"]
    assert not holds
    return dict(schema="heptakernel-bit-scan-line-evidence-delta.v4",base_tree=BASE,anchor_tree=ANCHOR,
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
        print("PASS exact original 54-receipt ledger plus 11, 7, 6 and 6 receipt deltas")
    else:sys.stdout.buffer.write(raw)


if __name__=="__main__":main()
