# SPDX-License-Identifier: GPL-2.0-only
"""Recompile either sealed select frame with the HIA short address modes."""
from functools import lru_cache
from pathlib import Path

import disk_init_short_views as short
from disk_init_boot_observe import digest, require, run

SLOT = 26
NAME = "026-frame-bridge.o"
PLAIN = "ca8ae4f8841d2b439aea879655088f0ba68bd015af951fe834e1452e9eba4adb"
EDGE = "1221db9ec50da35174a36d52a863caae291450e1836c26e61218bb73904ad373"
SOURCES = {PLAIN: "05c51583d5730912b28f8d340e5ed388452d4dec313ca43dbcf4239a4ac0f8fa",
           EDGE: "752e5f5c18d6a8f14990a271fcfd2e1ff8135307d501eea9707801474a891871"}
PROGRAMS = {PLAIN: "545e4f7ebf1d12769c89feb0c43b95e6e92db28cd16742e080d5ed9cef6b402a",
            EDGE: "4e0a4108055b385c98778ae90808c24b62ebf2491d729957003d81f20125929d"}
OBJECTS = {PLAIN: "b274406fac95a0b73751adcf1aeccd56b31f7aaf165f4e5258bb4829ce44ce2f",
           EDGE: "4d0ae3c4d327f865573747d38f99b8128985a9599f28b0c9337e5045555d5142"}


def sources(pin):
    import disk_init_select
    require(pin in SOURCES, "unsupported frame predecessor")
    source = disk_init_select.compose()
    if pin == EDGE:
        source = source.replace(b".disjoint.v1 ", b".edge.v1 ", 1)
        data = source.replace(b".edge.v1 ", b".shortedge.v1 ", 1)
    else:
        data = source.replace(b".disjoint.v1 ", b".shortdis.v1 ", 1)
    require(short.sha(source) == SOURCES[pin] and short.sha(data) == PROGRAMS[pin], "select source changed")
    return source, data


@lru_cache(maxsize=2)
def proof(original, raw):
    details = short.compare(original, raw)
    require(details["relocations"] == 7 and details["text_before"] - details["text_after"] == 17432,
            "select frame inventory changed")
    return tuple(details.items())


def provider(build, objects, compiler, pin):
    compiler = Path(compiler).resolve(strict=True)
    original = build / "native" / NAME
    require(digest(compiler) == short.COMPILER and objects[SLOT] == original and digest(original) == pin,
            "wrong frame or short compiler")
    source, data = sources(pin)
    directory = build / "short-select"
    directory.mkdir()
    old = original.read_bytes()
    require(short.sha(old) == pin and
            run(compiler, input=source, env={"PATH": ""}, cwd=directory) == old,
            "select predecessor build differs")
    raw = run(compiler, input=data, env={"PATH": ""}, cwd=directory)
    require(short.sha(raw) == OBJECTS[pin] and
            run(compiler, input=data, env={"PATH": ""}, cwd=directory) == raw and
            digest(compiler) == short.COMPILER, "short select compilation differs")
    proof(old, raw)
    path = directory / NAME
    path.write_bytes(raw)
    path.with_suffix(".hepta").write_bytes(data)
    objects[SLOT] = path


def metadata(build, images):
    if (build / "short-select/slots").exists():
        import disk_init_slot_select as slots
        return slots.metadata(build, images)
    old = (build / "native" / NAME).read_bytes()
    pin = short.sha(old)
    _, data = sources(pin)
    path = build / "short-select" / NAME
    raw = path.read_bytes()
    require(path.with_suffix(".hepta").read_bytes() == data and short.sha(raw) == OBJECTS[pin],
            "short select program or object changed")
    bindings = [short.bind(image, raw) for image in images]
    require(len(bindings) == 2 and bindings[0] == bindings[1], "select frame image pair differs")
    details = dict(proof(old, raw))
    return dict(slot=SLOT, compiler_sha256=short.COMPILER,
                source_sha256=PROGRAMS[pin], previous_source_sha256=SOURCES[pin],
                previous_sha256=pin, object_sha256=OBJECTS[pin], proof=details,
                text_savings=17432, aligned_savings=((details["text_before"]+15) & ~15) -
                ((details["text_after"]+15) & ~15), **bindings[0])


def verify(build, images, report):
    if "short_select" not in report:
        require(report["frame_bridge_sha256"] not in OBJECTS.values() and
                not (build / "short-select/slots").exists(), "missing short select receipt")
        if "short_views" in report and report["replaced_frame_bridge"]:
            old = (build / "native" / NAME).read_bytes()
            require(short.sha(old) == report["frame_bridge_sha256"], "wrong frame identity")
            short.bind(images[0], old)
        return
    require("short_views" in report and report["replaced_frame_bridge"] and
            report["short_select"] == metadata(build, images)
            and report["short_select"]["object_sha256"] == report["frame_bridge_sha256"],
            "short select evidence differs")


def select(build, objects, report):
    from virtio_blk_legacy_support import elf
    require("short_select" in report and objects[SLOT] == build / "native" / NAME,
            "incorrect select predecessor")
    verify(build, [elf((build / name).read_bytes()) for name in ("guest.elf", "guest32.elf")], report)
    objects[SLOT] = build / "short-select" / NAME
