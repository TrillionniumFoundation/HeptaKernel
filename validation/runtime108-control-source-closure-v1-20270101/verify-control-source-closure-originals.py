#!/usr/bin/env python3
"""Independently read the complete captured-controls source audit; no target execution."""
import argparse
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import tarfile

def sha(data):
    return hashlib.sha256(data).hexdigest()

def check(archive, index):
    raw = Path(archive).read_bytes()
    idx = json.loads(Path(index).read_bytes())
    assert idx["schema"] == "heptakernel.runtime108.control-source-closure-capsule.v1"
    assert len(raw) == idx["archive"]["bytes"] and sha(raw) == idx["archive"]["sha256"]
    contents = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:xz") as tar:
        members = tar.getmembers()
        assert len(members) == len(idx["members"])
        for member in members:
            name = member.name
            p = PurePosixPath(name)
            assert member.isfile() and not p.is_absolute() and ".." not in p.parts
            assert name == p.as_posix() and name not in contents
            expected = idx["members"][name]
            data = tar.extractfile(member).read()
            assert len(data) == member.size == expected["bytes"]
            assert sha(data) == expected["sha256"]
            assert member.mode == expected["mode"]
            assert member.uid == member.gid == member.mtime == 0
            contents[name] = data
    assert set(contents) == set(idx["members"])
    def read(name): return json.loads(contents[name])
    def observed(name):
        row = idx["members"][name]
        return {key: row[key] for key in ("bytes", "sha256", "mode")}
    r = read("audit/r2/report.json")
    r1 = read("audit/r1/report.json")
    assert r["schema"] == "heptakernel.runtime108.control-captured-source-closure-audit.v1"
    assert r["status"] == "PASS" and r1["status"] == "FAIL"
    assert r["original617_receipt_binds_modes"] is False
    assert r["original_reports_rewritten"] is False
    assert r["new_guest_executions"] == r["new_hia_compiler_invocations"] == r["new_native_subject_calls"] == 0
    for key, row in r["inputs"].items():
        data = contents["inputs/" + key + ".json"]
        assert len(data) == row["bytes"] and sha(data) == row["sha256"]
    baseline = read("inputs/baseline105.json")
    overlay = read("inputs/overlay82.json")
    consumers = read("inputs/consumers17.json")
    captured = read("inputs/control3.json")
    assert r["inputs"]["baseline105"]["sha256"] == "f6d4c6372b35f02d4bc690b960a52bcd4a026061a951c0ba5fb5d352a9060b47"
    assert r["inputs"]["control3"]["sha256"] == "004cb9cc60f4d36d9c17432ab90482032edcf781346fa8dcedd892b0723dc431"
    assert r["inputs"]["overlay82"]["sha256"] == consumers["base_overlay_sha256"]
    assert captured["status"] == "PASS" and len(captured["results"]) == 3
    root = PurePosixPath("/__w/HeptaKernel/HeptaKernel")
    expected, bucket = {}, {}
    for original in baseline["source_inputs"].values():
        assert "mode" not in original
        name = str(PurePosixPath(original["path"]).relative_to(root))
        row = observed("restored617/" + name)
        assert all(row[key] == original[key] for key in ("bytes", "sha256"))
        expected[name] = row
        bucket[name] = "original617"
    assert len(expected) == 617
    for key, count, label in (("new_composition_sources", 70, "overlay70"),
                              ("additional_consumer_sources", 12, "overlay12")):
        assert len(overlay[key]) == count
        for name, row in overlay[key].items():
            assert name not in expected and row["path"] == str(root / name)
            expected[name] = {key: row[key] for key in ("bytes", "sha256", "mode")}
            bucket[name] = label
    assert consumers["consumer_count"] == len(consumers["consumers"]) == 17
    for name, row in consumers["consumers"].items():
        assert name not in expected
        expected[name] = row["qualified"]
        bucket[name] = "consumers17"
    assert len(expected) == r["expected_union_sources"] == 716
    assert set(captured["sources"]) == set(r["rows"])
    assert len(captured["sources"]) == r["captured_sources"] == r["covered_sources"] == 630
    differences = []
    counts = {key: 0 for key in ("original617", "overlay70", "overlay12", "consumers17")}
    for name, row in captured["sources"].items():
        assert name in expected and row["original"]["path"] == str(root / name)
        first = observed("captured-original/" + name)
        saved = observed("captured-saved/" + name)
        assert first == saved
        assert first["mode"] == row["mode"]
        assert all(first[key] == row["original"][key] == row["saved"][key]
                   for key in ("bytes", "sha256"))
        declared = r["rows"][name]
        assert declared["original"] == row["original"] and declared["saved"] == row["saved"]
        assert declared["observed"] == first and declared["expected"] == expected[name]
        assert declared["bucket"] == bucket[name]
        assert declared["mode_bound_by_manifest"] == (bucket[name] != "original617")
        fields = ("bytes", "sha256") if bucket[name] == "original617" else ("bytes", "sha256", "mode")
        assert all(first[key] == expected[name][key] for key in fields)
        if bucket[name] == "original617" and first["mode"] != expected[name]["mode"]:
            differences.append(dict(path=name, restored_checkout_mode=expected[name]["mode"], captured_mode=first["mode"]))
        counts[bucket[name]] += 1
    assert counts == r["captured_buckets"] == dict(original617=580, overlay70=31, overlay12=7, consumers17=12)
    assert sorted(differences, key=lambda row: row["path"]) == sorted(r["restoration_mode_differences"], key=lambda row: row["path"])
    assert len(differences) == r["restoration_mode_difference_count"] == 446
    assert r["missing_sources"] == r["content_or_declared_mode_mismatches"] == []
    assert r["captured_original_and_saved_modes_verified"] is True
    return dict(schema=idx["schema"] + ".readback", status="PASS", archive=idx["archive"],
                members=len(contents), uncompressed_bytes=sum(len(data) for data in contents.values()),
                restored_sources=617, captured_sources=630, source_snapshots=1877,
                covered_sources=630, missing_sources=0, content_or_declared_mode_mismatches=0,
                historical_restored_mode_differences=446, original617_receipt_binds_modes=False,
                original_and_saved_capture_modes_match=True, failures_preserved=["audit/r1/report.json"],
                new_guest_executions=0, new_hia_compiler_invocations=0, new_native_subject_calls=0,
                original_reports_rewritten=False, full_linux_acceptance="HOLD")

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive", type=Path, required=True)
    p.add_argument("--index", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    a = p.parse_args()
    r = check(a.archive, a.index)
    with a.output.open("x") as f:
        json.dump(r, f, sort_keys=True, indent=2)
        f.write("\n")
    print(json.dumps(r, sort_keys=True))

if __name__ == "__main__":
    main()
