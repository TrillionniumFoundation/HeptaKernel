#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay archived Linux CLOEXEC observations without running a collector or VM."""
from __future__ import annotations
import argparse, hashlib, json, sys, tarfile, tempfile, types
from pathlib import Path, PurePosixPath

DECODERS = {
    "linux_owned_fionread_reference": (
        "r5/observations/sources/02-linux_owned_fionread_reference.py",
        "b19e2ea116fbc0aabf48d6d8de104aa26f12bf3ff64a72207d72a5026af388e9"),
    "linux_owned_cloexec_reference": (
        "r5/observations/sources/00-linux_owned_cloexec_reference.py",
        "1e3d7db99177e6282c537305a9cb2a37699e49b3c687eeca262738d0f51ac0c2"),
}
def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def replay(directory):
    directory = Path(directory).resolve()
    manifest = json.loads((directory / "manifest.json").read_bytes())
    assert manifest["schema"] == "heptakernel.cloexec-reference-capsule.v1"
    archive = directory / manifest["archive"]["name"]
    raw = archive.read_bytes()
    assert len(raw) == manifest["archive"]["bytes"]
    assert sha(raw) == manifest["archive"]["sha256"]
    expected = {row["member"]: row for row in manifest["members"]}
    assert len(expected) == len(manifest["members"])
    with tempfile.TemporaryDirectory(prefix="cloexec-observation-replay-") as temporary:
        root = Path(temporary)
        with tarfile.open(archive, "r:xz") as stream:
            members = stream.getmembers()
            assert len(members) == len(expected)
            assert {row.name for row in members} == set(expected)
            for member in members:
                path = PurePosixPath(member.name)
                assert member.isfile() and not path.is_absolute() and ".." not in path.parts
                content = stream.extractfile(member).read()
                wanted = expected[member.name]
                assert len(content) == wanted["bytes"] and sha(content) == wanted["sha256"]
                target = root.joinpath(*path.parts)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(content)
        for name, (member, digest) in DECODERS.items():
            path = root / member
            content = path.read_bytes()
            assert sha(content) == digest
            module = types.ModuleType(name)
            module.__file__ = str(path)
            sys.modules[name] = module
            exec(compile(content, str(path), "exec"), module.__dict__)
        decoder = sys.modules["linux_owned_cloexec_reference"]
        base = root / "r5/observations"
        report = json.loads((base / "report.json").read_bytes())
        rows = json.loads((base / "controls.json").read_bytes())
        assert report["schema"] == "heptakernel.linux-owned-cloexec-reference.v1"
        assert report["status"] == "PASS" and report["development_host_only"] is False
        assert rows == list(decoder.cases())
        assert (base / "cases.bin").read_bytes() == decoder.encode(rows)
        names = {"host": "host.stdout", "pc": "pc-records.bin", "q35": "q35-records.bin"}
        assert set(report["campaigns"]) == set(names)
        counts = {}
        for name, filename in names.items():
            observed = decoder.decode((base / filename).read_bytes(), rows)
            retained = {key: value for key, value in report["campaigns"][name].items()
                        if key not in ("observation", "target_kernel_execution")}
            assert json.loads(json.dumps(observed)) == retained
            assert observed["status"] == "PASS"
            if name != "host":
                assert observed["kernel"]["release"] == "7.3.4"
            counts[name] = observed["calls"]
        assert counts == {"host": 246, "pc": 246, "q35": 246}
        return {
            "schema": "heptakernel.cloexec-reference-capsule-replay.v1",
            "status": "PASS",
            "archive_members_verified": len(expected),
            "complete_member_bytes_verified": sum(row["bytes"] for row in expected.values()),
            "retained_observations_decoded": counts,
            "total_retained_observations_decoded": sum(counts.values()),
            "new_linux_executions": 0,
            "new_hia_calls": 0,
            "external_toolchain_and_kernel_build_not_reexecuted": True,
            "full_linux_acceptance": "HOLD",
        }

def main():
    if sys.flags.optimize or not __debug__:
        raise SystemExit("Archive replay requires assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, default=Path(__file__).resolve().parent)
    args = parser.parse_args()
    print(json.dumps(replay(args.directory), sort_keys=True))

if __name__ == "__main__":
    main()
