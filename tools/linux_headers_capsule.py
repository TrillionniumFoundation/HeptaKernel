#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Losslessly checkpoint header campaign tar streams against immutable bases.

The complete original tar byte stream is segmented into exact header/padding
bytes and regular-file contents. Repeated contents may refer to a member of a
fixed SHA-256 base archive. New bytes are retained once in numbered objects.
Readback reconstructs both the exact original tar and its original preset-9
XZ bytes; this is storage deduplication, never omission of original evidence.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import lzma
from pathlib import Path
import tarfile

SCHEMA = "heptakernel.lossless-header-campaign-capsule.v1"


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def encoded(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, ensure_ascii=True,
                      separators=(",", ":")).encode("ascii") + b"\n"


def regular_members(payload: bytes) -> list[tuple[str, bytes]]:
    result, seen = [], set()
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:*") as archive:
        for member in archive:
            if member.name in seen:
                raise ValueError("duplicate archive member")
            seen.add(member.name)
            if member.isfile():
                stream = archive.extractfile(member)
                data = stream.read()
                if len(data) != member.size:
                    raise ValueError("truncated archive member")
                result.append((member.name, data))
    return result


def baselines(paths: dict[str, Path]) -> tuple[dict, dict, dict]:
    identities, by_hash, contents = {}, {}, {}
    for name, path in paths.items():
        if not name or any(c not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-" for c in name):
            raise ValueError("invalid baseline identifier")
        payload = path.read_bytes()
        identities[name] = {"sha256": sha(payload), "bytes": len(payload),
                            "filename_hint": path.name}
        for member, data in regular_members(payload):
            digest = sha(data)
            contents[(name, member)] = data
            by_hash.setdefault(digest, {"baseline": name, "member": member})
    return identities, by_hash, contents


def tar_inventory(raw: bytes) -> tuple[list[dict], list[tuple[int, int]]]:
    members, spans, seen = [], [], set()
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
        for member in archive:
            if member.name in seen:
                raise ValueError("duplicate original tar member")
            seen.add(member.name)
            if member.sparse is not None:
                raise ValueError("sparse tar payloads are not supported")
            record = {"name": member.name, "type": member.type.decode("ascii", "backslashreplace"),
                      "size": member.size, "mode": member.mode,
                      "linkname": member.linkname, "offset": member.offset,
                      "offset_data": member.offset_data}
            if member.isfile():
                start, end = member.offset_data, member.offset_data + member.size
                if start < 0 or end > len(raw) or (spans and start < spans[-1][1]):
                    raise ValueError("invalid original tar payload offsets")
                record["sha256"] = sha(raw[start:end])
                spans.append((start, end))
            members.append(record)
    return members, spans


def add_tar_file(archive: tarfile.TarFile, name: str, data: bytes) -> None:
    info = tarfile.TarInfo(name)
    info.size = len(data)
    info.mode = 0o644
    info.mtime = 0
    archive.addfile(info, io.BytesIO(data))


def pack(original: Path, output: Path, base_paths: dict[str, Path],
         support: list[Path] | None = None) -> dict:
    original_xz = original.read_bytes()
    raw = lzma.decompress(original_xz)
    # Confirm the exact compression contract before referencing an original
    # checksum that the restore command could not reproduce.
    if lzma.compress(raw, preset=9) != original_xz:
        raise ValueError("original archive is not reproducible preset-9 XZ")
    member_inventory, spans = tar_inventory(raw)
    identities, known, _ = baselines(base_paths)
    sources, by_hash, objects = [], {}, {}

    def register(data: bytes) -> int:
        digest = sha(data)
        if digest in by_hash:
            return by_hash[digest]
        index = len(sources)
        reference = known.get(digest)
        if reference is None:
            reference = {"object": "objects/" + format(index, "08d")}
            objects[reference["object"]] = data
        sources.append({"sha256": digest, "bytes": len(data), **reference})
        by_hash[digest] = index
        return index

    segments, cursor = [], 0
    for start, end in spans:
        if cursor < start:
            segments.append(register(raw[cursor:start]))
        if start < end:
            segments.append(register(raw[start:end]))
        cursor = end
    if cursor < len(raw):
        segments.append(register(raw[cursor:]))
    support_rows, support_names = [], set()
    for path in support or []:
        if path.name in support_names:
            raise ValueError("duplicate support filename")
        support_names.add(path.name)
        support_rows.append({"name": path.name, "source": register(path.read_bytes())})
    used_bases = {source["baseline"] for source in sources if "baseline" in source}
    manifest = {
        "schema": SCHEMA,
        "original_archive": {"sha256": sha(original_xz), "bytes": len(original_xz),
                             "raw_tar_sha256": sha(raw), "raw_tar_bytes": len(raw),
                             "xz_preset": 9},
        "baselines": {name: identities[name] for name in sorted(used_bases)},
        "sources": sources, "segments": segments,
        "original_members": member_inventory,
        "original_members_sha256": sha(encoded(member_inventory)),
        "support_files": support_rows,
        "packer_sha256": sha(Path(__file__).read_bytes()),
        "qualification_credit": "Lossless evidence storage only; no new kernel or ABI qualification",
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(output, "w:xz", preset=9) as archive:
        add_tar_file(archive, "manifest.json", encoded(manifest))
        for name, data in objects.items():
            add_tar_file(archive, name, data)
    result, restored = verify(output, base_paths)
    if restored != original_xz:
        raise ValueError("original compressed bytes differ after capsule readback")
    return {**result, "new_object_count": len(objects),
            "new_object_bytes": sum(len(v) for v in objects.values()),
            "referenced_unique_sources": sum("baseline" in r for r in sources)}


def verify(capsule: Path, base_paths: dict[str, Path]) -> tuple[dict, bytes]:
    payload = capsule.read_bytes()
    files = dict(regular_members(payload))
    if "manifest.json" not in files:
        raise ValueError("capsule has no manifest")
    manifest = json.loads(files["manifest.json"])
    if manifest["schema"] != SCHEMA:
        raise ValueError("unexpected capsule schema")
    required = set(manifest["baselines"])
    if not required <= set(base_paths):
        raise ValueError("missing immutable baseline archive")
    # Verify each referenced archive as a whole before looking up its member.
    identities, _, baseline_contents = baselines({k: base_paths[k] for k in sorted(required)})
    for name, identity in manifest["baselines"].items():
        if any(identity[k] != identities[name][k] for k in ("sha256", "bytes")):
            raise ValueError("immutable baseline archive identity mismatch")
    contents, seen_hashes, expected_files = [], set(), {"manifest.json"}
    for source in manifest["sources"]:
        if source["sha256"] in seen_hashes:
            raise ValueError("duplicate content-addressed source")
        seen_hashes.add(source["sha256"])
        if ("object" in source) == ("baseline" in source):
            raise ValueError("ambiguous capsule source")
        if "object" in source:
            name = source["object"]
            if not name.startswith("objects/") or name not in files:
                raise ValueError("missing capsule object")
            expected_files.add(name)
            data = files[name]
        else:
            key = (source["baseline"], source["member"])
            if key not in baseline_contents:
                raise ValueError("missing immutable baseline member")
            data = baseline_contents[key]
        if len(data) != source["bytes"] or sha(data) != source["sha256"]:
            raise ValueError("capsule source content identity mismatch")
        contents.append(data)
    if set(files) != expected_files:
        raise ValueError("unindexed extra capsule objects")
    if any(not isinstance(i, int) or isinstance(i, bool) or i < 0 or i >= len(contents)
           for i in manifest["segments"]):
        raise ValueError("invalid capsule segment index")
    support_names = set()
    for support in manifest["support_files"]:
        name, index = support["name"], support["source"]
        if (not isinstance(name, str) or not name or name in support_names
                or "/" in name or "\\" in name):
            raise ValueError("invalid or duplicate support filename")
        support_names.add(name)
        if (not isinstance(index, int) or isinstance(index, bool)
                or index < 0 or index >= len(contents)):
            raise ValueError("invalid support source index")
    raw = b"".join(contents[index] for index in manifest["segments"])
    original = manifest["original_archive"]
    if original["xz_preset"] != 9:
        raise ValueError("unsupported original compression contract")
    if len(raw) != original["raw_tar_bytes"] or sha(raw) != original["raw_tar_sha256"]:
        raise ValueError("original tar byte stream identity mismatch")
    inventory, _ = tar_inventory(raw)
    if (inventory != manifest["original_members"]
            or sha(encoded(inventory)) != manifest["original_members_sha256"]):
        raise ValueError("original member inventory mismatch")
    restored = lzma.compress(raw, preset=original["xz_preset"])
    if len(restored) != original["bytes"] or sha(restored) != original["sha256"]:
        raise ValueError("original compressed archive identity mismatch")
    return {"status": "EXACT_ORIGINAL_COMPRESSED_ARCHIVE_RECONSTRUCTED",
            "capsule_sha256": sha(payload), "capsule_bytes": len(payload),
            "original_archive_sha256": original["sha256"],
            "original_archive_bytes": original["bytes"],
            "original_raw_tar_sha256": original["raw_tar_sha256"],
            "original_members": len(inventory),
            "required_baselines": manifest["baselines"],
            "all_original_bytes_recoverable": True}, restored


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=["pack", "verify", "restore"])
    parser.add_argument("--original", type=Path)
    parser.add_argument("--capsule", type=Path, required=True)
    parser.add_argument("--base", action="append", default=[], metavar="ID=ARCHIVE")
    parser.add_argument("--support", action="append", default=[], type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    base_paths = {}
    for entry in args.base:
        name, separator, value = entry.partition("=")
        if not separator or name in base_paths:
            parser.error("each --base must have a unique ID=ARCHIVE")
        base_paths[name] = Path(value).resolve()
    if args.operation == "pack":
        if args.original is None:
            parser.error("pack requires --original")
        result = pack(args.original.resolve(), args.capsule.resolve(), base_paths, args.support)
    else:
        result, original = verify(args.capsule.resolve(), base_paths)
        if args.operation == "restore":
            if args.output is None or args.output.exists():
                parser.error("restore requires a new --output path")
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_bytes(original)
    print(json.dumps(result, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
