# SPDX-License-Identifier: GPL-2.0-only
"""Rebuild VFS owners and scalar providers with disjoint-edge HIA lowering."""
from hashlib import sha256
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
COMPILER = "89e470d87d15205ea6ceba6f0e78c8879b11437ad539a01d3415c54a5afef998"
SLOTS = (15, 21)
ALL_SLOTS = SLOTS + (1, 2, 4, 8)
NAMES = ("015-owner.o", "021-owner.o", "001-sequential.o", "002-positional.o", "004-scalar.o", "008-seeking.o")
SYMBOLS = ("open_owner", "open_owner_rwf",
           "vfs_exec_io_syscalls",
           "vfs_exec_pio_syscalls",
           "vfs_dupfd_syscalls",
           "vfs_dense_seek_syscalls")
SOURCE = ("b08e354beb9efc18f2773cd34a2635829e5be9b6c5238eaf2cf8f43493f1c5b8",
          "916787e6f95146c47398235a1d14dcba490a684b0ac89d8a28693b6b6eba7f2d",
          "30465219ce1de1771fed7c0b3b9687874236e929eae91195b549df1951efcbe2",
          "6b4e37c8fbdd9a4344a463ba6247e8abe771743670617defb3144ae010da0675",
          "9e6e5956d768eb88c8a621f4a4f724bcef1be2a217bbe2c93480cea11078410e",
          "ab197d36b2ef825f03d375ebc46fcd04d931a0f705b7a81704c8de3252dfa12a")
PREVIOUS = ("41bcf1c64c676b928c34204550281e037ab22f770113defd7800d889eb010342",
            "350fe69acd3589bd46eebf00d16442d96393749f9e4beb7f7ad8b9f8185d8ccc",
            "26a1f7d929c568be19607a632ec180cb25a9fb266aad3111b027f3f48cc753b0",
            "462e57929022a60f11a4831a5bd35938e7c1b1ab75b9599404fc246a08479059",
            "5b561d3ddf3c082236364de3526eff9d39f89431f5443addefe718cb1f1380ae",
            "7de80b6699df5f501f21eab51739fe6dbe63fa6473eb78193a607e69e15dcc83")
OBJECTS = ("f7fb36724edadc7090826acc9565e916e626842ff9bf4ddc13a9f71aa2641499",
           "f572d71a730e662fba0140cdcebf0dd49ae17e0dfb89b1681cce90bf55856173",
           "53f298053b6ac66a8869a8d8f79be571832f49d1c7a13ddfa739047c45f4ca90",
           "b9286c9f0d5f1e2eda2c3bf62df729497c16453eeecad725e8cc086a93957a0e",
           "ada517f707e9ae2ce8cd4d62b263b9d525ab41c3ca41201ee74e92bb2d8ea032",
           "64ef75f4b2366349db5ce6af7c0834921dbef706cdc9ef7f079c29130604301a")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(raw):
    return sha256(raw).hexdigest()


def source(index, *, edge=True):
    name = SYMBOLS[index]
    original = (ROOT / "src" / (("vfs_" if index < 2 else "x86_") + name + ".hepta")).read_bytes()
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


def metadata(*, scalar=False):
    return {name: dict(slot=ALL_SLOTS[i], compiler_sha256=COMPILER, original_source_sha256=SOURCE[i],
                       source_sha256=digest(source(i)), previous_sha256=PREVIOUS[i],
                       object_sha256=OBJECTS[i])
            for i, name in enumerate(SYMBOLS if scalar else SYMBOLS[:2])}


def providers(image, objects, compiler=None, *, scalar=False):
    """Keep the sealed originals in native/ and use explicit replacements at link time."""
    for i, slot in enumerate(ALL_SLOTS if scalar else SLOTS):
        name = SYMBOLS[i]
        require(objects[slot].name == NAMES[i] and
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
    return metadata(scalar=scalar)
