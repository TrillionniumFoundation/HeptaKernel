# SPDX-License-Identifier: GPL-2.0-only
"""Apply the exact-import short HIA mode to the selected usercopy frame."""
from functools import lru_cache
import json
from pathlib import Path

from disk_init_boot_observe import ROOT, digest, require, run
import disk_init_short_views as short
import rebuild_disk_init_short_views as toolchain

COMPILER = "7fa0c147261908c1cf232ec762c7f44659f2da0793d716a3f47b5a10c012f7f3"
SLOT = 75
NAME = "075-usercopy-frame.o"


def inputs(build, info):
    import disk_init_signal_files as files
    profile = info.get("profile", "mknod")
    lock = ROOT / toolchain.USER_LOCK
    require(digest(lock) == toolchain.USER_LOCK_SHA and
            json.loads(lock.read_bytes())["compiler_sha256"] == COMPILER,
            "short UserViews compiler lock changed")
    source = files.frame(profile)
    original = build / "native" / NAME
    require((build / "task.hepta").read_bytes() == source and
            info["frame"] == files.split.measure(source)
            and digest(original) == files.OBJECTS[profile][0], "wrong usercopy frame predecessor")
    head, tail = source.split(b"\n", 1)
    heads = {b"hia-asm.v1 hepta.hia.program.userviews.v1 selfhost_elf": b"shortuser",
             b"hia-asm.v1 hepta.hia.program.viewedge.v1 selfhost_elf": b"shortuedge"}
    require(head in heads, "unsupported UserViews input")
    data = b"hia-asm.v1 hepta.hia.program." + heads[head] + b".v1 selfhost_elf\n" + tail
    return original, source, data, files.OBJECTS[profile][0]


@lru_cache(maxsize=2)
def proof(before, after):
    return tuple(short.compare(before, after, abi=".hia.uabi").items())


def provider(build, objects, compiler, info):
    compiler = Path(compiler).resolve(strict=True)
    original, source, data, pin = inputs(build, info)
    require(digest(compiler) == COMPILER and objects[SLOT] == original,
            "wrong short UserViews provider or compiler")
    directory = build / "short-user-views"
    directory.mkdir()
    before = original.read_bytes()
    require(short.sha(before) == pin and
            run(compiler, input=source, cwd=directory, env={"PATH": ""}) == before,
            "UserViews predecessor does not reproduce")
    after = run(compiler, input=data, cwd=directory, env={"PATH": ""})
    require(after == run(compiler, input=data, cwd=directory, env={"PATH": ""}) and
            digest(compiler) == COMPILER, "short UserViews compiler output changed")
    proof(before, after)
    path = directory / NAME
    path.write_bytes(after)
    path.with_suffix(".hepta").write_bytes(data)
    objects[SLOT] = path
    return short.sha(after)


def metadata(build, images, info):
    if (build / "short-user-views/slots").exists():
        import disk_init_slot_user_views as slots
        return slots.metadata(build, images, info)
    original, source, data, pin = inputs(build, info)
    path = build / "short-user-views" / NAME
    before, after = original.read_bytes(), path.read_bytes()
    require(short.sha(before) == pin and path.with_suffix(".hepta").read_bytes() == data,
            "short UserViews inputs changed")
    details = dict(proof(before, after))
    bindings = [short.bind(image, after) for image in images]
    require(len(bindings) == 2 and bindings[0] == bindings[1], "short UserViews image pair differs")
    a, b = details["text_before"], details["text_after"]
    require(a > b, "UserViews frame failed to shrink")
    return dict(slot=SLOT, compiler_sha256=COMPILER, lock_sha256=toolchain.USER_LOCK_SHA,
                previous_sha256=pin, previous_source_sha256=short.sha(source),
                source_sha256=short.sha(data), object_sha256=short.sha(after), proof=details,
                text_savings=a-b, aligned_savings=((a+15) & ~15)-((b+15) & ~15), **bindings[0])


def verify(build, images, report):
    if "short_user_views" not in report:
        short.bind(images[0], (build / "native" / NAME).read_bytes())
        return
    require("short_file_ops" in report and "file_operations" in report and
            report["short_user_views"] == metadata(build, images, report["file_operations"]),
            "short UserViews metadata changed")


def select(build, objects, report):
    from virtio_blk_legacy_support import elf
    require("short_user_views" in report and objects[SLOT] == build / "native" / NAME,
            "wrong UserViews selection")
    verify(build, [elf((build / name).read_bytes()) for name in ("guest.elf", "guest32.elf")], report)
    objects[SLOT] = build / "short-user-views" / NAME
