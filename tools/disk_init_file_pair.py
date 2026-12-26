# SPDX-License-Identifier: GPL-2.0-only
"""Compile and pin a Userviews frame and its corresponding Disjoint file provider."""
import build_disk_init_file_ops_split as split
import build_disk_init_credential_queries as base
from build_disk_init_credential_queries import digest, require


def build_pair(compiler, disjoint, output, profile, compose, pins):
    compiler = compiler.resolve(strict=True)
    disjoint = disjoint.resolve(strict=True)
    require(digest(compiler.read_bytes()) == split.task.COMPILER and
            digest(disjoint.read_bytes()) == base.COMPILER, "wrong split compilers")
    frame, files = compose()
    user = base.compile_bridge(compiler, frame)
    ordinary = base.compile_bridge(disjoint, files)
    require((frame, files) == compose() and (digest(user), digest(ordinary)) == pins,
            "changed split inputs or providers")
    output.mkdir(parents=True, exist_ok=False)
    objects = base.providers(output)
    require(digest(objects[75].read_bytes()) == split.task.PARENT and
            base.compile_bridge(disjoint, base.BRIDGE.read_bytes()) == objects[26].read_bytes(),
            "unexpected baseline providers")
    bridge = split.compat.compose()
    (output / "bridge.hepta").write_bytes(bridge)
    (output / "usercopy.hepta").write_bytes(frame)
    (output / "file-ops.hepta").write_bytes(files)
    objects[26].write_bytes(base.compile_bridge(disjoint, bridge))
    objects[75].write_bytes(user)
    objects.append(objects[75].with_name("102-file-ops.o"))
    objects[-1].write_bytes(ordinary)
    base.link(output, objects)
    return dict(profile=profile, native_objects=len(objects),
                full_linux_acceptance="HOLD", default_changed=False,
                usercopy=split.measure(frame), file_ops=split.measure(files),
                sha256={p.name: digest(p.read_bytes()) for p in (
                    objects[26], objects[75], objects[-1], output / "guest.elf",
                    output / "guest32.elf")})
