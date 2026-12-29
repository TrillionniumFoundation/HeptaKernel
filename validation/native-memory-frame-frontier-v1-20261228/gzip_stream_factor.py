#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Losslessly factor a gzip stream into its complete payload and encoding recipe."""
from pathlib import Path
import argparse, gzip, hashlib, json, struct, sys, zlib
assert __debug__ and not sys.flags.optimize

def identity(path):
    path = Path(path)
    digest, size = hashlib.sha256(), 0
    with path.open("rb") as stream:
        while chunk := stream.read(1 << 20):
            digest.update(chunk); size += len(chunk)
    return dict(bytes=size, sha256=digest.hexdigest())

def gzip_header(stream):
    header = bytearray(stream.read(10))
    assert len(header) == 10 and header[:3] == b"\x1f\x8b\x08"
    flags = header[3]
    assert not flags & 0xe0
    if flags & 4:
        field = stream.read(2); assert len(field) == 2
        extra = stream.read(struct.unpack("<H", field)[0])
        assert len(extra) == struct.unpack("<H", field)[0]
        header += field + extra
    for flag in (8, 16):
        if flags & flag:
            while True:
                value = stream.read(1); assert value
                header += value
                if value == b"\0": break
    if flags & 2:
        value = stream.read(2); assert len(value) == 2
        header += value
    return bytes(header)

def factor(source, payload, reconstructed):
    source, payload, reconstructed = map(Path, (source, payload, reconstructed))
    assert source.is_file() and not payload.exists() and not reconstructed.exists()
    original = identity(source)
    with source.open("rb") as raw:
        header = gzip_header(raw)
        raw.seek(-8, 2); trailer = raw.read(8)
    assert header[8] == 2, "This recipe requires the original level-9 gzip stream"
    compressor = zlib.compressobj(9, zlib.DEFLATED, -15, 8, zlib.Z_DEFAULT_STRATEGY)
    payload.parent.mkdir(parents=True, exist_ok=True)
    reconstructed.parent.mkdir(parents=True, exist_ok=True)
    with gzip.open(source, "rb") as incoming, payload.open("xb") as plain, reconstructed.open("xb") as outgoing:
        outgoing.write(header)
        while chunk := incoming.read(1 << 20):
            plain.write(chunk); outgoing.write(compressor.compress(chunk))
        body_end = outgoing.tell()
        finishes = {
            "finish": compressor.copy().flush(zlib.Z_FINISH),
            "sync-flush-then-finish": compressor.flush(zlib.Z_SYNC_FLUSH) + compressor.flush(zlib.Z_FINISH),
        }
        matched = None
        for name, ending in finishes.items():
            outgoing.seek(body_end); outgoing.truncate()
            outgoing.write(ending + trailer); outgoing.flush()
            if identity(reconstructed) == original:
                matched = name; break
        assert matched is not None, "Gzip could not be reconstructed exactly; retain its original bytes instead"
    assert identity(source) == original and identity(reconstructed) == original
    return dict(schema="heptakernel.exact-gzip-factor.v1", original=original,
        payload=identity(payload), header_hex=header.hex(), trailer_hex=trailer.hex(),
        level=9, wbits=-15, mem_level=8, strategy=zlib.Z_DEFAULT_STRATEGY,
        finish=matched, zlib_compile_version=zlib.ZLIB_VERSION, zlib_runtime_version=zlib.ZLIB_RUNTIME_VERSION,
        exact_original_gzip_reconstructed=True)

def restore(payload, recipe, output):
    payload, output = Path(payload), Path(output)
    assert recipe["schema"] == "heptakernel.exact-gzip-factor.v1"
    assert recipe["exact_original_gzip_reconstructed"] is True
    assert (recipe["level"], recipe["wbits"], recipe["mem_level"], recipe["strategy"]) == (9, -15, 8, 0)
    assert identity(payload) == recipe["payload"] and not output.exists()
    compressor = zlib.compressobj(9, zlib.DEFLATED, -15, 8, zlib.Z_DEFAULT_STRATEGY)
    output.parent.mkdir(parents=True, exist_ok=True)
    with payload.open("rb") as incoming, output.open("xb") as outgoing:
        outgoing.write(bytes.fromhex(recipe["header_hex"]))
        while chunk := incoming.read(1 << 20):
            outgoing.write(compressor.compress(chunk))
        if recipe["finish"] == "sync-flush-then-finish":
            outgoing.write(compressor.flush(zlib.Z_SYNC_FLUSH))
        else:
            assert recipe["finish"] == "finish"
        outgoing.write(compressor.flush(zlib.Z_FINISH))
        outgoing.write(bytes.fromhex(recipe["trailer_hex"]))
    assert identity(output) == recipe["original"], "Exact gzip restoration failed; no replay credit"
    return identity(output)

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--source", type=Path, required=True)
    p.add_argument("--payload", type=Path, required=True)
    p.add_argument("--reconstructed", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    a = p.parse_args()
    result = factor(a.source, a.payload, a.reconstructed)
    result.update(original_path=str(a.source.resolve()), payload_path=str(a.payload.resolve()),
                  reconstructed_path=str(a.reconstructed.resolve()))
    with a.output.open("x") as target:
        json.dump(result, target, sort_keys=True, indent=2); target.write("\n")
    print(json.dumps(result, sort_keys=True))

if __name__ == "__main__": main()
