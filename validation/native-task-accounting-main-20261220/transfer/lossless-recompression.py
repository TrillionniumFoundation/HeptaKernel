import gzip, hashlib, json, lzma, os, pathlib, sys, tarfile, time
root = pathlib.Path("/home/qq/heptakernel-accounting-main-8a1b-20261220-r2/build")
src = root / "accounting-main-native-r2-complete.tar.gz"
dst = root / "accounting-main-native-r2-complete.tar.xz"
receipt = root / "accounting-main-native-r2-xz-receipt.json"
want = "57e8e82929217bb7317f8b6b571b19384a35683f2e38f78401a18462931e35c3"
def sha(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1048576), b""): h.update(chunk)
    return h.hexdigest()
assert sha(src) == want
assert not dst.exists() and not receipt.exists()
tar_hash = hashlib.sha256(); tar_size = 0
with gzip.open(src, "rb") as inp, dst.open("xb") as raw, lzma.LZMAFile(raw, "w", preset=6) as out:
    for chunk in iter(lambda: inp.read(1048576), b""):
        tar_hash.update(chunk); tar_size += len(chunk); out.write(chunk)
h = hashlib.sha256(); n = 0
with lzma.open(dst, "rb") as f:
    for chunk in iter(lambda: f.read(1048576), b""): h.update(chunk); n += len(chunk)
assert n == tar_size and h.hexdigest() == tar_hash.hexdigest()
def members(path):
    found = {}
    with tarfile.open(path, "r:*") as archive:
        for member in archive:
            assert member.isdir() or member.isfile(), member.name
            if member.isdir(): continue
            assert member.name not in found
            stream = archive.extractfile(member); digest = hashlib.sha256(); size = 0
            for chunk in iter(lambda: stream.read(1048576), b""): digest.update(chunk); size += len(chunk)
            assert size == member.size
            found[member.name] = dict(bytes=size, sha256=digest.hexdigest(), mode=member.mode)
    return found
original = members(src); transformed = members(dst)
assert original == transformed and len(original) == 1271
assert sha(src) == want
result = dict(schema="heptakernel.accounting-archive-lossless-recompression.v1", status="PASS",
    source_commit="0bf8c766df5974bebd556a43f0a16ec6574433c7",
    source_tree="2f4930a13347b409b4408f81cd345734ded8742c",
    original=dict(path=str(src),bytes=src.stat().st_size,sha256=want),
    recompressed=dict(path=str(dst),bytes=dst.stat().st_size,sha256=sha(dst)),
    decompressed_tar=dict(bytes=tar_size,sha256=tar_hash.hexdigest()),
    identical_complete_members=len(original),
    original_archive_unchanged=True, additional_subject_entries=0,
    member_identity_manifest="accounting-main-native-r2-xz-members.json")
with (root / result["member_identity_manifest"]).open("x") as f: json.dump(original,f,sort_keys=True,indent=2); f.write("\n")
with receipt.open("x") as f: json.dump(result,f,sort_keys=True,indent=2); f.write("\n")
print(json.dumps(result, sort_keys=True), flush=True)
