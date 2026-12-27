# SPDX-License-Identifier: GPL-2.0-only
"""Rebuild both VFS open-description owners with disjoint-edge HIA lowering."""
from hashlib import sha256
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
COMPILER = "89e470d87d15205ea6ceba6f0e78c8879b11437ad539a01d3415c54a5afef998"
SLOTS = (15, 21)
SYMBOLS = ("open_owner", "open_owner_rwf")
SOURCE = ("b08e354beb9efc18f2773cd34a2635829e5be9b6c5238eaf2cf8f43493f1c5b8",
          "916787e6f95146c47398235a1d14dcba490a684b0ac89d8a28693b6b6eba7f2d")
PREVIOUS = ("41bcf1c64c676b928c34204550281e037ab22f770113defd7800d889eb010342",
            "350fe69acd3589bd46eebf00d16442d96393749f9e4beb7f7ad8b9f8185d8ccc")
OBJECTS = ("f7fb36724edadc7090826acc9565e916e626842ff9bf4ddc13a9f71aa2641499",
           "f572d71a730e662fba0140cdcebf0dd49ae17e0dfb89b1681cce90bf55856173")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(raw):
    return sha256(raw).hexdigest()


def source(index, *, edge=True):
    name = SYMBOLS[index]
    original = (ROOT / "src" / ("vfs_" + name + ".hepta")).read_bytes()
    header, body = original.split(b"\n", 1)
    require(digest(original) == SOURCE[index] and header == b"hia-asm.v1 hepta.hia.program.v8 selfhost_elf",
            "VFS owner source identity")
    profile = "edge" if edge else "disjoint"
    return (f"hia-asm.v1 hepta.hia.program.{profile}.v1 selfhost_elf\nexports({name})\n".encode() + body)


def emit(compiler, index, *, edge=True):
    binary = Path(compiler).resolve()
    require(digest(binary.read_bytes()) == COMPILER, "VFS edge compiler identity")
    result = subprocess.run([binary], input=source(index, edge=edge), capture_output=True,
                            check=True, env={"PATH": ""}, timeout=120)
    require(not result.stderr and digest(result.stdout) == (OBJECTS if edge else PREVIOUS)[index]
            and digest(binary.read_bytes()) == COMPILER, "VFS owner compilation")
    return result.stdout


def metadata():
    return {name: dict(slot=SLOTS[i], compiler_sha256=COMPILER, original_source_sha256=SOURCE[i],
                       source_sha256=digest(source(i)), previous_sha256=PREVIOUS[i],
                       object_sha256=OBJECTS[i])
            for i, name in enumerate(SYMBOLS)}


def providers(image, objects, compiler=None):
    """Keep the sealed originals in native/ and use explicit replacements at link time."""
    for i, slot in enumerate(SLOTS):
        name = SYMBOLS[i]
        require(objects[slot].name == f"{slot:03d}-owner.o" and
                digest(objects[slot].read_bytes()) == PREVIOUS[i], "VFS owner predecessor")
        prefix = image / ("edge-" + name)
        doc, obj = prefix.with_suffix(".hepta"), prefix.with_suffix(".o")
        if compiler is not None:
            raw = emit(compiler, i)
            require(raw == emit(compiler, i), "VFS owner repeat build")
            doc.write_bytes(source(i))
            obj.write_bytes(raw)
        require(doc.read_bytes() == source(i) and digest(obj.read_bytes()) == OBJECTS[i],
                "VFS owner compiled inputs")
        objects[slot] = obj
    return metadata()
