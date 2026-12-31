#!/usr/bin/env python3
"""Restore complete static evidence after verifying every transport byte and mode."""
import argparse
import hashlib
import io
import json
import lzma
import pathlib
import stat
import tarfile

INDEX_SHA256 = "f0368730760fada2ec8291af75a513768824a90d0fe5b235f9d54fc98c5eb3b3"
ARCHIVE_SHA256 = "8e99f10261dd7525c59ac7d0672e8d143062ecb5db5a816b11c88a01f8a357fd"
ARCHIVE_BYTES = 3580576
MAX_TAR_BYTES = 536870912


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def plain_path(name):
    p = pathlib.PurePosixPath(name)
    if not name or p.is_absolute() or ".." in p.parts or str(p) != name:
        raise ValueError("Noncanonical archive path")
    return p


def regular_bytes(path):
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode) or path.is_symlink():
        raise ValueError("Nonregular evidence input")
    return path.read_bytes()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=pathlib.Path)
    args = parser.parse_args()
    here = pathlib.Path(__file__).resolve().parent
    raw_index = regular_bytes(here / "original-evidence.index.json")
    if digest(raw_index) != INDEX_SHA256:
        raise ValueError("Index identity mismatch")
    index = json.loads(raw_index)
    assert index["schema"] == "heptakernel.current-exec-prepare-static-archive.v1"
    assert index["archive_sha256"] == ARCHIVE_SHA256
    assert index["archive_bytes"] == ARCHIVE_BYTES
    parts = []
    offset = 0
    for number, row in enumerate(index["parts"]):
        name = f"original-evidence.tar.xz.part-{number:03d}"
        assert row["path"] == name and row["offset"] == offset
        raw = regular_bytes(here / name)
        assert len(raw) == row["bytes"] and digest(raw) == row["sha256"]
        blob = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
        assert blob == row["git_blob_sha1"]
        parts.append(raw)
        offset += len(raw)
        assert offset <= ARCHIVE_BYTES
    compressed = b"".join(parts)
    assert offset == ARCHIVE_BYTES and digest(compressed) == ARCHIVE_SHA256
    decoder = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=268435456)
    payload = decoder.decompress(compressed, max_length=MAX_TAR_BYTES + 1)
    assert len(payload) <= MAX_TAR_BYTES and decoder.eof and not decoder.unused_data
    assert len(payload) % 512 == 0
    expected = index["members"]
    found = {}
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:") as archive:
        members = archive.getmembers()
        assert len(members) == index["member_count"] == len(expected)
        total = 0
        for member in members:
            name = member.name
            plain_path(name)
            assert name not in found and name in expected
            row = expected[name]
            assert member.mode == row["mode"] and 0 <= member.mode <= 0o777
            assert not member.linkname
            if member.isdir():
                assert row["kind"] == "directory" and member.size == 0
                found[name] = None
            else:
                assert member.isfile() and row["kind"] == "file"
                raw = archive.extractfile(member).read()
                assert len(raw) == member.size == row["bytes"]
                assert digest(raw) == row["sha256"]
                found[name] = raw
                total += len(raw)
        assert set(found) == set(expected) and total == index["payload_bytes"]
        assert not any(payload[archive.offset:])
    for name in found:
        parent = plain_path(name).parent
        while str(parent) != ".":
            assert expected[str(parent)]["kind"] == "directory"
            parent = parent.parent
    output = args.output.absolute()
    assert not output.exists() and not output.is_symlink()
    assert output.parent.resolve(strict=True) == output.parent
    output.mkdir(mode=0o700)
    directories = sorted((n for n, raw in found.items() if raw is None),
                         key=lambda n: (len(plain_path(n).parts), n))
    for name in directories:
        (output / name).mkdir(mode=0o700)
    for name, raw in found.items():
        if raw is None:
            continue
        target = output / name
        with target.open("xb") as sink:
            sink.write(raw)
        target.chmod(expected[name]["mode"])
    for name in reversed(directories):
        (output / name).chmod(expected[name]["mode"])
    for name, raw in found.items():
        target = output / name
        assert stat.S_IMODE(target.lstat().st_mode) == expected[name]["mode"]
        if raw is not None:
            assert regular_bytes(target) == raw
        else:
            assert target.is_dir() and not target.is_symlink()
    print(json.dumps(dict(schema="heptakernel.current-exec-prepare-static-restore.v1",
        status="FULL_BYTE_AND_MODE_RESTORE_PASS", member_count=len(found),
        payload_bytes=total, archive_bytes=ARCHIVE_BYTES, archive_sha256=ARCHIVE_SHA256,
        source_commit=index["source_commit"], native_subject_calls=0,
        compiler_invocations=0, guest_executions=0), sort_keys=True))


if __name__ == "__main__":
    main()
