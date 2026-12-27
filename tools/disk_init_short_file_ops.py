# SPDX-License-Identifier: GPL-2.0-only
"""Bind shortened file-operation groups to their existing HIA profile locks."""
from contextlib import contextmanager
from functools import lru_cache
from tempfile import TemporaryDirectory
from pathlib import Path

import disk_init_short_views as short
from disk_init_boot_observe import digest, require, run

KINDS = ("file", "metadata", "process", "accounting", "event")
START = 102


def mode(raw):
    head, tail = raw.split(b"\n", 1)
    modes = {b"hia-asm.v1 hepta.hia.program." + old + b".v1 selfhost_elf":
             b"hia-asm.v1 hepta.hia.program." + new + b".v1 selfhost_elf"
             for old, new in ((b"disjoint", b"shortdis"), (b"edge", b"shortedge"))}
    require(head in modes, "unsupported file provider compiler profile")
    return modes[head] + b"\n" + tail


def inputs(build, info):
    import disk_init_signal_files as files
    profile = info.get("profile", "mknod")
    require(profile in files.OBJECTS, "unknown short file profile")
    files.verify_metadata(build, info)
    sources, expected = files.source(profile), files.OBJECTS[profile]
    require(len(sources) == len(expected) and 2 <= len(expected) <= len(KINDS) + 1,
            "invalid file provider count")
    require(digest(build / "native/075-usercopy-frame.o") == expected[0]
            and info["compiler_sha256"] == files.compiler_sha(profile)
            and info["frame"] == files.split.measure(sources[0])
            and info["files"] == files.split.measure(sources[1]), "user frame drift")
    rows = []
    for i, source in enumerate(sources[1:]):
        kind = KINDS[i]
        doc = build / f"{kind}-ops.hepta"
        original = build / f"native/{START+i}-{kind}-ops.o"
        record = info[kind] if i else info
        require(source == doc.read_bytes() and short.sha(source) == record["source_sha256"]
                and digest(original) == expected[i+1] == record["object_sha256"],
                "file operation input lock changed")
        rows.append((kind, original, source, expected[i+1]))
    return rows


@lru_cache(maxsize=8)
def proof(old, new):
    # Immutable byte inputs allow verify and relink to share a full decode.
    return tuple(short.compare(old, new).items())


def providers(build, objects, compiler, info):
    compiler = Path(compiler).resolve(strict=True)
    require(digest(compiler) == short.COMPILER, "wrong short file compiler")
    rows = inputs(build, info)
    require(objects[START:START+len(rows)] == [r[1] for r in rows], "wrong file operation predecessors")
    directory = build / "short-file-ops"
    directory.mkdir()
    result = []
    for _, original, source, pin in rows:
        data = mode(source)
        old = original.read_bytes()
        require(short.sha(old) == pin and run(compiler, input=source, env={"PATH": ""}, cwd=directory) == old,
                "file operation predecessor does not reproduce")
        raw = run(compiler, input=data, env={"PATH": ""}, cwd=directory)
        require(raw == run(compiler, input=data, env={"PATH": ""}, cwd=directory),
                "short file provider repeat build differs")
        proof(old, raw)
        path = directory / original.name
        path.write_bytes(raw)
        path.with_suffix(".hepta").write_bytes(data)
        result.append(path)
    require(digest(compiler) == short.COMPILER, "short file compiler changed")
    objects[START:START+len(rows)] = result
    return result


def metadata(build, images, info):
    if (build / "short-file-ops/slots").exists():
        import disk_init_slot_file_ops as local
        return local.metadata(build, images, info)
    result = {}
    saved, aligned = 0, 0
    for i, (kind, original, source, pin) in enumerate(inputs(build, info)):
        path = build / "short-file-ops" / original.name
        old, raw = original.read_bytes(), path.read_bytes()
        data = mode(source)
        require(short.sha(old) == pin and path.with_suffix(".hepta").read_bytes() == data,
                "short file provider inputs changed")
        comparison = dict(proof(old, raw))
        bindings = [short.bind(image, raw) for image in images]
        require(len(bindings) == 2 and bindings[0] == bindings[1], "short file image pair differs")
        a, b = comparison["text_before"], comparison["text_after"]
        require(a > b, "file provider did not shrink")
        saved += a - b
        aligned += ((a+15) & ~15) - ((b+15) & ~15)
        result[kind] = dict(slot=START+i, previous_sha256=pin, source_sha256=short.sha(data),
                            object_sha256=short.sha(raw), proof=comparison, **bindings[0])
    return dict(compiler_sha256=short.COMPILER, toolchain_sha256=short.toolchain.LOCK_SHA,
                providers=result, text_savings=saved, aligned_savings=aligned)


def verify(build, images, report):
    info = report["file_operations"]
    if "short_file_ops" not in report:
        short.bind(images[0], (build / "native/102-file-ops.o").read_bytes())
        return
    if "slots" in report["short_file_ops"]:
        require("slots" in report.get("short_select", {}), "missing file slot compiler")
    require("short_views" in report and report["short_file_ops"] == metadata(build, images, info),
            "short file group changed")


def select(build, objects, report):
    """Resolve the compatibility relink only after validating the old files."""
    from virtio_blk_legacy_support import elf
    require("short_file_ops" in report, "missing short file evidence")
    images = [elf((build / path).read_bytes()) for path in ("guest.elf", "guest32.elf")]
    verify(build, images, report)
    rows = inputs(build, report["file_operations"])
    prior = [row[1] for row in rows]
    require(objects[START:START+len(rows)] == prior, "file operation group order changed")
    objects[START:START+len(rows)] = [build / "short-file-ops" / p.name for p in prior]


@contextmanager
def projection(build, objects):
    """Expose the selected link inputs under the ABI checkers' original slot names."""
    with TemporaryDirectory(prefix="file-abi-") as tmp:
        target = Path(tmp)
        for original in sorted((build / "native").glob("*.o")):
            slot = int(original.name.split("-", 1)[0])
            (target / original.name).write_bytes(objects[slot].read_bytes())
        yield target
