# SPDX-License-Identifier: GPL-2.0-only
"""Rebuild VFS owners and scalar providers with disjoint-edge HIA lowering."""
from hashlib import sha256
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
COMPILER = "89e470d87d15205ea6ceba6f0e78c8879b11437ad539a01d3415c54a5afef998"
SLOTS = (15, 21)
ALL_SLOTS = SLOTS + (1, 2, 4, 8)
DESCRIPTOR_SLOTS = ALL_SLOTS + (3, 5, 6, 7, 9, 10, 11, 12)
NAMES = ("015-owner.o", "021-owner.o", "001-sequential.o", "002-positional.o", "004-scalar.o", "008-seeking.o",
         "003-opening.o",
         "005-lifecycle.o",
         "006-truncation.o",
         "007-replacement.o",
         "009-status_flags.o",
         "010-description_query.o",
         "011-closing_range.o",
         "012-fionread.o")
SYMBOLS = ("open_owner", "open_owner_rwf",
           "vfs_exec_io_syscalls",
           "vfs_exec_pio_syscalls",
           "vfs_dupfd_syscalls",
           "vfs_dense_seek_syscalls",
           "vfs_open_syscalls",
           "vfs_lifecycle_syscalls",
           "vfs_truncate_syscalls",
           "vfs_replace_syscalls",
           "vfs_status_flags_syscalls",
           "vfs_dupfd_query_syscalls",
           "vfs_close_range_syscalls",
           "vfs_fionread_syscalls")
SOURCE = ("b08e354beb9efc18f2773cd34a2635829e5be9b6c5238eaf2cf8f43493f1c5b8",
          "916787e6f95146c47398235a1d14dcba490a684b0ac89d8a28693b6b6eba7f2d",
          "30465219ce1de1771fed7c0b3b9687874236e929eae91195b549df1951efcbe2",
          "6b4e37c8fbdd9a4344a463ba6247e8abe771743670617defb3144ae010da0675",
          "9e6e5956d768eb88c8a621f4a4f724bcef1be2a217bbe2c93480cea11078410e",
          "ab197d36b2ef825f03d375ebc46fcd04d931a0f705b7a81704c8de3252dfa12a",
          "fe18eec5c5e954fa87621171308a7ff2ee3192adcbef8d0ecf1e0b24d35ec635",
          "f51734d4dfca90a4302460a3d6b2da5b9728b434764ebb4d3abbb9a3beb44f3a",
          "dd2d94fe126bccc8d594aec77bb5a1ed40bf6f261284b836da9aef24172b61fb",
          "3b00a3a5ed73396bb08cf624694c08955b13259d36c8525e506c6811ee43d1b0",
          "a2e29f191442b21f3e7651b21f6035d21e5efdf88e5987132afc72be6deebfb5",
          "98add7678ba6bdeef82a31c14f997867012f391397bcfe05a01eb1af244e525d",
          "43ae3ed9f08d31b432b190155de3e27bfbf833d4b700e3f74fc493be577083cc",
          "adfc320ef3fc5dd84c2b97081a35850802c4946bb8a04e02a0cb1738fce8094d")
PREVIOUS = ("41bcf1c64c676b928c34204550281e037ab22f770113defd7800d889eb010342",
            "350fe69acd3589bd46eebf00d16442d96393749f9e4beb7f7ad8b9f8185d8ccc",
            "26a1f7d929c568be19607a632ec180cb25a9fb266aad3111b027f3f48cc753b0",
            "462e57929022a60f11a4831a5bd35938e7c1b1ab75b9599404fc246a08479059",
            "5b561d3ddf3c082236364de3526eff9d39f89431f5443addefe718cb1f1380ae",
            "7de80b6699df5f501f21eab51739fe6dbe63fa6473eb78193a607e69e15dcc83",
            "178fb460ab73b268b0f1ecc53c93b9a3b9c2170ec37198d70fef85fd2daf6c6e",
            "61f26f120f30fb91ad95414ae46274d4f0b68049eb6bc02192227ccd757c2591",
            "5ee26810de1475ac699508d5b51c5b572aa7c39da03271c68b82fd364b056c96",
            "67fb190b78d4ab4dfe3bc7308d5bf2178aadfedd91e3698fafa2a2732c29519f",
            "9f37ce74b8f7b5386b20f7f6067af21ee1986dcbdc2515bbc6d75e20a8b16967",
            "09589dccf8c08607c3d0f0eee9472afefd65776a11dcadca8dbb7545d711aae0",
            "4bc7ea26135d2957ee278eb3e76cb195c73587b4f16662be12300abf2fd87889",
            "b745bdb2ea52ca963b94284166c0d5ff7bebbfe59e2fbd0d108c98560c0c906a")
OBJECTS = ("f7fb36724edadc7090826acc9565e916e626842ff9bf4ddc13a9f71aa2641499",
           "f572d71a730e662fba0140cdcebf0dd49ae17e0dfb89b1681cce90bf55856173",
           "53f298053b6ac66a8869a8d8f79be571832f49d1c7a13ddfa739047c45f4ca90",
           "b9286c9f0d5f1e2eda2c3bf62df729497c16453eeecad725e8cc086a93957a0e",
           "ada517f707e9ae2ce8cd4d62b263b9d525ab41c3ca41201ee74e92bb2d8ea032",
           "64ef75f4b2366349db5ce6af7c0834921dbef706cdc9ef7f079c29130604301a",
           "07be501a251f57b8c536d6ea38f782df04f0e9b5a86290a0b9d8f8601f8931a4",
           "4f83746ac4a90d9c8e087b128b2b0f8198efd477efa9a1a03282dfd845ca3188",
           "ba602f5852cbb9556306bba8f5262286db9eacb54663fbf5987a097160e99a18",
           "f1fe4eeda3c8b2755b2fb7d045b30049f9756919bda570a041a1c3e0721095cc",
           "384524666da698104e7be4c79e3ec1c835d92055ef487224ba58a09922333d1f",
           "f7f895e29743ea4fc76fb5554f387a8048a457ec61d45c6cfd753fad1ba2b662",
           "c44858d33875d35cd80f4f0ab6ba6c94e8c37206fd7676c1836987bb39a842f6",
           "7223509e9ba9b1e05225e3c5b5a205ea4ab42e0e52227b5d1929a2db48e12411")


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


def slots(*, scalar=False, descriptors=False):
    require(not descriptors or scalar, "descriptor edges require scalar edges")
    return DESCRIPTOR_SLOTS if descriptors else ALL_SLOTS if scalar else SLOTS


def metadata(*, scalar=False, descriptors=False):
    selected = slots(scalar=scalar, descriptors=descriptors)
    return {name: dict(slot=selected[i], compiler_sha256=COMPILER, original_source_sha256=SOURCE[i],
                       source_sha256=digest(source(i)), previous_sha256=PREVIOUS[i],
                       object_sha256=OBJECTS[i])
            for i, name in enumerate(SYMBOLS[:len(selected)])}


def providers(image, objects, compiler=None, *, scalar=False, descriptors=False):
    """Keep the sealed originals in native/ and use explicit replacements at link time."""
    for i, slot in enumerate(slots(scalar=scalar, descriptors=descriptors)):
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
    return metadata(scalar=scalar, descriptors=descriptors)
