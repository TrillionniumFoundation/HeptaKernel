#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure-data inspection of one future linked ordinary32 wait4 image.

No file is opened and no linker, loader, model, gate or native code is invoked.
The caller must separately bind the candidate identity to original successful
campaign/preparation evidence, and bound this function's resources.
"""
from __future__ import annotations

import hashlib
import json
import re
import struct

DEPENDENCY_ID = {"bytes": 47703, "sha256": "639c35f6c8d49fd14593796a4f13b9ab51f88d6c0d87f9685d5b9822ad7b6687",
                 "git_blob": "a3c4f05fcdc4cac1ad367c9bc3ff4d46e6188b09"}
PREPARER_SOURCE = "79534e50f993217433cdca75b7caad6ffbaebe85"
GATE_CHECKER_SOURCE = "adb5038a528cba02d2a40e669b198abd69ac6269"
OLD_LINK_OBSERVER_SOURCE = "def4050e08d9a2b64489d4c39e3739a8f0f7853e"
PROVIDER_PINS = json.loads(r'''[
  {
    "index": 0,
    "role": "io-providers/router.o",
    "archive_member": "runtime-build/native/disk-exec/bridge-baseline/baseline/common-vfs/io-providers/router.o",
    "bytes": 4376,
    "sha256": "23f18949a314822604b4d2f38e173c76dbc6636b2d207ca1023bdfafccbb8c75",
    "original_text_sha256": "b7020856b0dea1f88f938b0b777a564626d8f8b4d26c450b392b64a66dbcb992"
  },
  {
    "index": 1,
    "role": "io-providers/sequential.o",
    "archive_member": "runtime-build/native/disk-exec/bridge-baseline/baseline/common-vfs/io-providers/sequential.o",
    "bytes": 61912,
    "sha256": "26a1f7d929c568be19607a632ec180cb25a9fb266aad3111b027f3f48cc753b0",
    "original_text_sha256": "4f1f7e0aede1d2716da7452be9b4f816e7e00174ef856dc23843e3957030ed35"
  },
  {
    "index": 2,
    "role": "io-providers/positional.o",
    "archive_member": "runtime-build/native/disk-exec/bridge-baseline/baseline/common-vfs/io-providers/positional.o",
    "bytes": 71984,
    "sha256": "462e57929022a60f11a4831a5bd35938e7c1b1ab75b9599404fc246a08479059",
    "original_text_sha256": "d0de8ec6572c5f7802cfcb4e73d30e06ccb76b09ff2cec1e60893f5232d87aa9"
  },
  {
    "index": 3,
    "role": "common-vfs/opening.o",
    "archive_member": "runtime-build/native/disk-exec/bridge-baseline/baseline/common-vfs/opening.o",
    "bytes": 36168,
    "sha256": "178fb460ab73b268b0f1ecc53c93b9a3b9c2170ec37198d70fef85fd2daf6c6e",
    "original_text_sha256": "9146b3974826076f0fc2b02362176527db9d18c4e513a86634e9187b3cfe2e0b"
  },
  {
    "index": 4,
    "role": "common-vfs/scalar.o",
    "archive_member": "runtime-build/native/disk-exec/bridge-baseline/baseline/common-vfs/scalar.o",
    "bytes": 87624,
    "sha256": "5b561d3ddf3c082236364de3526eff9d39f89431f5443addefe718cb1f1380ae",
    "original_text_sha256": "f9b071d337f4a3398fe97ee4192cd0238a89b813cd7c614b50afacd1ba9451ca"
  },
  {
    "index": 5,
    "role": "common-vfs/lifecycle.o",
    "archive_member": "runtime-build/native/disk-exec/bridge-baseline/baseline/common-vfs/lifecycle.o",
    "bytes": 35120,
    "sha256": "61f26f120f30fb91ad95414ae46274d4f0b68049eb6bc02192227ccd757c2591",
    "original_text_sha256": "1439e3b5e2923aa0e2ec42df0965aa5ce3311561ded3121bda269a783584ce47"
  },
  {
    "index": 6,
    "role": "common-vfs/truncation.o",
    "archive_member": "runtime-build/native/disk-exec/bridge-baseline/baseline/common-vfs/truncation.o",
    "bytes": 23536,
    "sha256": "5ee26810de1475ac699508d5b51c5b572aa7c39da03271c68b82fd364b056c96",
    "original_text_sha256": "22ffc6ad13977ad8e5a85dc4877f1c3a2eb9e640d0b0fcb2a737616b356f34c9"
  },
  {
    "index": 7,
    "role": "common-vfs/replacement.o",
    "archive_member": "runtime-build/native/disk-exec/bridge-baseline/baseline/common-vfs/replacement.o",
    "bytes": 31808,
    "sha256": "67fb190b78d4ab4dfe3bc7308d5bf2178aadfedd91e3698fafa2a2732c29519f",
    "original_text_sha256": "f27bcd2839effbca919fcb236242bbe15d9931cb0334b0019a296b14ae02d14e"
  },
  {
    "index": 8,
    "role": "common-vfs/seeking.o",
    "archive_member": "runtime-build/native/disk-exec/bridge-baseline/baseline/common-vfs/seeking.o",
    "bytes": 34384,
    "sha256": "7de80b6699df5f501f21eab51739fe6dbe63fa6473eb78193a607e69e15dcc83",
    "original_text_sha256": "01adb05c67bb5568c1eea30c2b134aede311c5cd23807b10a50807069332dc99"
  },
  {
    "index": 9,
    "role": "common-vfs/status_flags.o",
    "archive_member": "runtime-build/native/disk-exec/bridge-baseline/baseline/common-vfs/status_flags.o",
    "bytes": 18864,
    "sha256": "9f37ce74b8f7b5386b20f7f6067af21ee1986dcbdc2515bbc6d75e20a8b16967",
    "original_text_sha256": "bfc5033615c1a21984688ccf3e09299d0551875ebc47c0cbae8f26ef716c8f8e"
  },
  {
    "index": 10,
    "role": "common-vfs/description_query.o",
    "archive_member": "runtime-build/native/disk-exec/bridge-baseline/baseline/common-vfs/description_query.o",
    "bytes": 17008,
    "sha256": "09589dccf8c08607c3d0f0eee9472afefd65776a11dcadca8dbb7545d711aae0",
    "original_text_sha256": "1b2268097439d9464a4f6812d07c0e74464a80cbd776af0678083662ede7f14b"
  },
  {
    "index": 11,
    "role": "common-vfs/closing_range.o",
    "archive_member": "runtime-build/native/disk-exec/bridge-baseline/baseline/common-vfs/closing_range.o",
    "bytes": 25408,
    "sha256": "4bc7ea26135d2957ee278eb3e76cb195c73587b4f16662be12300abf2fd87889",
    "original_text_sha256": "17db486ea74f3a97615ba947445faebb415079f8c53b5af42158170a6f0662c9"
  },
  {
    "index": 12,
    "role": "common-vfs/fionread.o",
    "archive_member": "runtime-build/native/disk-exec/bridge-baseline/baseline/common-vfs/fionread.o",
    "bytes": 15232,
    "sha256": "b745bdb2ea52ca963b94284166c0d5ff7bebbfe59e2fbd0d108c98560c0c906a",
    "original_text_sha256": "8235690a47d09af6bf9118c76bfeaa0cb250488f43ebe05021c229f0b865a642"
  },
  {
    "index": 13,
    "role": "common-vfs/legacy_open.o",
    "archive_member": "runtime-build/native/disk-exec/bridge-baseline/baseline/common-vfs/legacy_open.o",
    "bytes": 6296,
    "sha256": "6e7166a98c69604faa7e36eb59c9ab7a4b7198008e44c40664b81d2b20ea1ff5",
    "original_text_sha256": "b2f382b24d12d124303f04fa87623ebac8847cc32c025c70d28d032b92dec505"
  },
  {
    "index": 14,
    "role": "iovec-providers/adapter.o",
    "archive_member": "runtime-build/native/disk-exec/bridge-baseline/baseline/common-vfs/iovec-providers/adapter.o",
    "bytes": 18528,
    "sha256": "24a459be9de1dbeace92cdfd79c793da25245b319ef1c345620b651e85f87843",
    "original_text_sha256": "76ccac4bfd0b696f1bea3258ad919dfd746302705afa52bef2d3a47e2b55299a"
  },
  {
    "index": 15,
    "role": "iovec-providers/owner.o",
    "archive_member": "runtime-build/native/disk-exec/bridge-baseline/baseline/common-vfs/iovec-providers/owner.o",
    "bytes": 142896,
    "sha256": "41bcf1c64c676b928c34204550281e037ab22f770113defd7800d889eb010342",
    "original_text_sha256": "0ed25701e0101adf9a3f7af1c87a2a571438546598e1b727bc06149eb4a351e5"
  },
  {
    "index": 16,
    "role": "iovec-providers/iovec.o",
    "archive_member": "runtime-build/native/disk-exec/bridge-baseline/baseline/common-vfs/iovec-providers/iovec.o",
    "bytes": 30528,
    "sha256": "10eebda22bf6489bfc46abec04f5e4b8ee6698aac1e137616de24bd4926fd19a",
    "original_text_sha256": "b7a9cf78f8e15a02ce48e89668b9bf6d792d3292b7e16180ab524f853a167455"
  },
  {
    "index": 17,
    "role": "iovec-providers/ram.o",
    "archive_member": "runtime-build/native/disk-exec/bridge-baseline/baseline/common-vfs/iovec-providers/ram.o",
    "bytes": 15440,
    "sha256": "1c9f893628e00579b5e796de0fa04d055f4af157542743f39f4b2304399410e3",
    "original_text_sha256": "6fd2ea6c4b91c43f66086b906fe107f8704f09a95735fb11ac3840c0eedff9c5"
  },
  {
    "index": 18,
    "role": "preadv-providers/adapter.o",
    "archive_member": "runtime-build/native/disk-exec/bridge-baseline/baseline/common-vfs/preadv-providers/adapter.o",
    "bytes": 19856,
    "sha256": "efdab3f655de550abed8aedda468d21f2c45bc38edb10b5f8ff12e752b1cbf6f",
    "original_text_sha256": "bd4bc809b293cf9144f8d13a7d4dcdfb2bbf8de401115b8600741b7184a80691"
  },
  {
    "index": 19,
    "role": "preadv-providers/ram.o",
    "archive_member": "runtime-build/native/disk-exec/bridge-baseline/baseline/common-vfs/preadv-providers/ram.o",
    "bytes": 38856,
    "sha256": "3124ebe1ec78a66a23f9d1916015cc3f93500848588032f0d360806c4a9b86dd",
    "original_text_sha256": "6a01b47aeca14086949607e3b6db147bc98f32c46e6ec6d3320e828c7934e180"
  },
  {
    "index": 20,
    "role": "preadv2-providers/adapter.o",
    "archive_member": "runtime-build/native/disk-exec/bridge-baseline/baseline/common-vfs/preadv2-providers/adapter.o",
    "bytes": 34800,
    "sha256": "b1f8bb0a513d093bacec39c050c4afddb029a9df8dd5d2610a1758a57b5b006d",
    "original_text_sha256": "5a6bed9efd5b0f7ec9243963b812b828c164cf984bbfbdf0e188ca09c09d3579"
  },
  {
    "index": 21,
    "role": "preadv2-providers/owner.o",
    "archive_member": "runtime-build/native/disk-exec/bridge-baseline/baseline/common-vfs/preadv2-providers/owner.o",
    "bytes": 150584,
    "sha256": "350fe69acd3589bd46eebf00d16442d96393749f9e4beb7f7ad8b9f8185d8ccc",
    "original_text_sha256": "33fb519a95f1880f4901881095a9c09dc31ee76c7b713787af48b7e2ec015c8b"
  },
  {
    "index": 22,
    "role": "common-vfs/unified-router.o",
    "archive_member": "runtime-build/native/disk-exec/bridge-baseline/baseline/common-vfs/unified-router.o",
    "bytes": 24832,
    "sha256": "7bed2f1423411afc2af71a8f4fa895717ba51e94fa31e541322b540b9b01bb7f",
    "original_text_sha256": "3ccb746a6dc76901009be959abe0b9b7794299b9a77b426d9e7acc5612062235"
  },
  {
    "index": 23,
    "role": "ordinary-extra/packet.o",
    "archive_member": "runtime-build/native/disk-exec/bridge-baseline/baseline/ordinary-extra/packet.o",
    "bytes": 2640,
    "sha256": "fdee90aa745e60351811048c84f0a10958aa31c827992fd80fc43159cff0bb02",
    "original_text_sha256": "bc637e6acdd2acd94bf3504dd8ebcf6db9e973c373fa0722d72cf17a14a5ac14"
  },
  {
    "index": 24,
    "role": "ordinary-extra/staging.o",
    "archive_member": "runtime-build/native/disk-exec/bridge-baseline/baseline/ordinary-extra/staging.o",
    "bytes": 2944,
    "sha256": "8cc60a25dc83d887f24023ec1a2d33d48752da1b3a6715d8a716fa0ba6fb591d",
    "original_text_sha256": "ed3bc518678f17114d565237636a8f6fd2b0a5702f57142e9cc1190b10e1cd55"
  },
  {
    "index": 25,
    "role": "ordinary-extra/importer.o",
    "archive_member": "runtime-build/native/disk-exec/bridge-baseline/baseline/ordinary-extra/importer.o",
    "bytes": 64656,
    "sha256": "632684bffbae4b6a9f611402f6351b082e86defa3b699c559aca5805a13d09dd",
    "original_text_sha256": "9474c548ec95d88c64a01df8bb0f11723aa1dcb812ee9d1bf3d74e619f9b0457"
  },
  {
    "index": 27,
    "role": "disk-elf-providers/parser.o",
    "archive_member": "runtime-build/native/disk-exec/disk-elf-providers/parser.o",
    "bytes": 57160,
    "sha256": "5bb70ffee6607afa4d79c54e7fe7a347e86dfd8e36c2ce2d14bac08567100823",
    "original_text_sha256": "18551f0ade03e5d4e5f6f9d299924e9bd5c0cb4d4a9c10c951a22dcb940107cd"
  },
  {
    "index": 28,
    "role": "disk-elf-providers/load.o",
    "archive_member": "runtime-build/native/disk-exec/disk-elf-providers/load.o",
    "bytes": 20248,
    "sha256": "f60b9da5ce77ed2ab1ad5166ac6bc28f60fe7e77b7653006ed90becf82424113",
    "original_text_sha256": "8f8f982f30f7d672d2332913ac579ca3af6e39a3d465ae2ba416a45dfd377649"
  },
  {
    "index": 29,
    "role": "disk-elf-providers/plan.o",
    "archive_member": "runtime-build/native/disk-exec/disk-elf-providers/plan.o",
    "bytes": 13656,
    "sha256": "0d11cb3f017fac9907f0ea80262c8bd485a2bf50eaf9fc1dbefad68226e0d283",
    "original_text_sha256": "ff7d1b8e8776ce464a599df91db6358366ce378d56948d50ae9334102e03b288"
  },
  {
    "index": 30,
    "role": "disk-elf-providers/fill.o",
    "archive_member": "runtime-build/native/disk-exec/disk-elf-providers/fill.o",
    "bytes": 9776,
    "sha256": "e16743d1bd567efc069b530e07fbb07899afc49db1628ecd88907de606388a7a",
    "original_text_sha256": "4a289240550544691f76cf5f63bfe2212c7d1e9faccd2222fbb74c15726b6479"
  },
  {
    "index": 31,
    "role": "disk-elf-providers/stack.o",
    "archive_member": "runtime-build/native/disk-exec/disk-elf-providers/stack.o",
    "bytes": 8144,
    "sha256": "54b66119a893daf23f74eed527a13e07f79bf5275d952f4fec8175de216ca104",
    "original_text_sha256": "ca32a02a12613117edc820191d86c6c3f55ef90186ee83edd29146a56800bb82"
  }
]''')
POLICY = json.loads(r'''{
  "allowed_dynamic_tags": {
    "4": "DT_HASH",
    "5": "DT_STRTAB",
    "6": "DT_SYMTAB",
    "10": "DT_STRSZ",
    "11": "DT_SYMENT",
    "16": "DT_SYMBOLIC",
    "24": "DT_BIND_NOW",
    "30": "DT_FLAGS",
    "1879047925": "DT_GNU_HASH",
    "1879048187": "DT_FLAGS_1"
  },
  "allowed_DT_FLAGS_bits": 10,
  "allowed_DT_FLAGS_1_bits": 1
}''')
CANDIDATE_METADATA = {"bytes": 1952, "sha256": "75ed53fdc0260c4dd1b2f3cfe88f4c5c5b6c5f63c1faf595647e2a3f2fa49a71",
                      "git_blob": "ae8f8b83f24de24f09087c3877f505f89a19d49b"}
FRAME_ENTRY = "native_vfs_frame_bridge"
MAX_FILE = 16 << 20
OBJECT_LIMIT = 1 << 20
OBJECT_TOTAL_LIMIT = 16 << 20
MAX_RECORDS = 1024
PAGE = 4096
ELF = ELF_HEADER = struct.Struct("<16sHHIQQQIHHHHHH")
SH = SECTION = struct.Struct("<IIQQQQIIQQ")
PH = struct.Struct("<IIQQQQQQ")
SYM = SYMBOL = struct.Struct("<IBBHQQ")
DYN = struct.Struct("<qQ")
RELOCATION = struct.Struct("<QQq")
GNU_HASH = 0x6ffffef5
FLAGS_1 = 0x6ffffffb
SCALARS = frozenset(range(1, 6)) | frozenset(range(10, 16))
PARAMETERS = SCALARS | {6, 7}
RESULTS = SCALARS | {0, 16}
NAMES = b"\0.text\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0.rela.text\0.hia.abi\0"
# Exact inert encodings used by GNU BFD's documented x86 code fill.
# Only complete sequences of these encodings are allowed in <=15-byte gaps.
NOP_ENCODINGS = tuple(bytes.fromhex(value) for value in (
    "90", "6690", "0f1f00", "0f1f4000", "0f1f440000",
    "660f1f440000", "0f1f8000000000", "0f1f840000000000",
    "660f1f840000000000", "662e0f1f840000000000",
))


def need(condition, message):
    if not condition:
        raise ValueError(message)


def identity(raw):
    return {
        "bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest(),
    }


def exact_id(row):
    need(type(row) is dict, "identity is a JSON object")
    need(type(row.get("bytes")) is int and row["bytes"] >= 0, "identity byte count")
    need(type(row.get("sha256")) is str and re.fullmatch("[0-9a-f]{64}", row["sha256"]), "SHA256 identity")
    need(type(row.get("git_blob")) is str and re.fullmatch("[0-9a-f]{40}", row["git_blob"]), "Git blob identity")
    return {key: row[key] for key in ("bytes", "sha256", "git_blob")}


def metadata_records(data):
    """Decode then reconstruct all 320 bytes of every canonical typed record."""
    need(len(data) >= 32 and data[:8] == b"HIALVW01", "metadata magic")
    version, count, stride = struct.unpack_from("<3Q", data, 8)
    need(version == 1 and stride == 320 and 1 <= count <= MAX_RECORDS and len(data) == 32 + count * stride,
         "whole metadata extent")
    records, seen, reached_imports = [], set(), False
    exports = imports = 0
    rebuilt = bytearray(b"HIALVW01" + struct.pack("<3Q", 1, count, 320))
    for index in range(count):
        at = 32 + index * 320
        kind, length, arity, result, effects = struct.unpack_from("<5Q", data, at)
        need(kind in (1, 2) and 1 <= length <= 128 and arity <= 6, "record kind/name/arity")
        name_raw = data[at + 168:at + 168 + length]
        need(re.fullmatch(rb"[A-Za-z_][A-Za-z_0-9]*", name_raw) is not None, "ASCII identifier")
        name = name_raw.decode("ascii")
        need(name not in seen, "duplicate name inside object")
        seen.add(name)
        parameters = list(struct.unpack_from("<16Q", data, at + 40))
        need(all(x in PARAMETERS for x in parameters[:arity]) and not any(parameters[arity:]), "canonical parameter lanes")
        need(result in RESULTS and effects & ~14 == 0, "typed result/effects")
        register_words = sum(2 if x in (6, 7) else 1 for x in parameters[:arity])
        need(register_words <= 6, "SysV register word limit")
        symbol, calls, contract = struct.unpack_from("<3Q", data, at + 296)
        need(symbol == index + 2 and contract == 1, "symbol index and borrowed contract")
        if kind == 2:
            need(not reached_imports and calls == 0, "exports precede imports and have no consumer calls")
            exports += 1
        else:
            reached_imports = True
            need(1 <= calls <= 8192, "positive bounded imported call count")
            imports += 1
        rebuilt.extend(struct.pack("<5Q", kind, length, arity, result, effects))
        rebuilt.extend(struct.pack("<16Q", *parameters))
        rebuilt.extend(name_raw.ljust(128, b"\0"))
        rebuilt.extend(struct.pack("<3Q", symbol, calls, contract))
        records.append({"index": index, "kind": kind, "name": name, "parameters": parameters[:arity],
                        "result": result, "effects": effects, "register_words": register_words,
                        "symbol": symbol, "calls": calls, "contract": contract})
    need(1 <= exports <= 128 and imports <= 64, "per-object export/import capacities")
    need(bytes(rebuilt) == data, "complete record reconstruction including all padding")
    return records


def object_view(raw):
    """Strict producer layout, symbols, typed ABI and every external CALL slot."""
    need(64 + 512 <= len(raw) <= OBJECT_LIMIT, "bounded ELF object")
    header = ELF_HEADER.unpack_from(raw)
    table_at = header[6]
    need(table_at <= len(raw) and len(raw) - table_at == 512, "exact eight-section table and EOF")
    rows = [SECTION.unpack_from(raw, table_at + index * 64) for index in range(8)]
    text_size = rows[1][5]
    metadata_at, metadata_size = rows[7][4], rows[7][5]
    need(0 < text_size <= len(raw) - 64 and 0 <= metadata_at <= len(raw) and
         metadata_size <= len(raw) - metadata_at, "preliminary text and metadata bounds")
    metadata = raw[metadata_at:metadata_at + metadata_size]
    records = metadata_records(metadata)
    symbols_at = (64 + text_size + 7) & ~7
    symbol_bytes = (2 + len(records)) * 24
    strings = b"\0" + b"".join(row["name"].encode("ascii") + b"\0" for row in records)
    strings_at = symbols_at + symbol_bytes
    names_at = strings_at + len(strings)
    relocations_at = (names_at + len(NAMES) + 7) & ~7
    call_count = sum(row["calls"] for row in records)
    need(call_count <= 8192, "relocation capacity")
    relocations_size = call_count * 24
    expected_metadata_at = relocations_at + relocations_size
    expected_end = expected_metadata_at + len(metadata)
    need(expected_end + 512 == len(raw), "canonical whole object length")
    expected_header = ELF_HEADER.pack(b"\x7fELF\x02\x01\x01" + bytes(9),
        1, 62, 1, 0, 0, expected_end, 0, 64, 0, 0, 64, 8, 4)
    need(raw[:64] == expected_header, "canonical complete ELF header")
    expected_rows = [
        (0,) * 10,
        (1, 1, 6, 0, 64, text_size, 0, 0, 16, 0),
        (7, 2, 0, 0, symbols_at, symbol_bytes, 3, 2, 8, 24),
        (15, 3, 0, 0, strings_at, len(strings), 0, 0, 1, 0),
        (23, 3, 0, 0, names_at, len(NAMES), 0, 0, 1, 0),
        (33, 1, 0, 0, names_at + len(NAMES), 0, 0, 0, 1, 0),
        (49, 4, 0, 0, relocations_at, relocations_size, 2, 1, 8, 24),
        (60, 1, 0, 0, expected_metadata_at, len(metadata), 0, 0, 8, 0),
    ]
    need(rows == expected_rows, "all canonical section headers")
    need(raw[64 + text_size:symbols_at] == bytes(symbols_at - 64 - text_size) and
         raw[names_at + len(NAMES):relocations_at] == bytes(relocations_at - names_at - len(NAMES)), "all object padding")
    need(raw[strings_at:names_at] == strings and raw[names_at:names_at + len(NAMES)] == NAMES, "whole string tables")
    need(raw[symbols_at:symbols_at + 48] == bytes(24) + SYMBOL.pack(0, 3, 0, 1, 0, 0), "null/local section symbols")
    name_at, spans = 1, []
    for row in records:
        symbol = SYMBOL.unpack_from(raw, symbols_at + row["symbol"] * 24)
        exported = row["kind"] == 2
        need(symbol[:4] == (name_at, 18, 0, 1 if exported else 0), "metadata/symbol correspondence")
        if exported:
            value, size = symbol[4:]
            need(size > 0 and value < text_size and size <= text_size - value, "complete exported function span")
            spans.append({"name": row["name"], "offset": value, "bytes": size})
        else:
            need(symbol[4:] == (0, 0), "undefined imported symbol")
        name_at += len(row["name"]) + 1
    ordered = sorted(spans, key=lambda row: row["offset"])
    need(all(left["offset"] + left["bytes"] <= right["offset"] for left, right in zip(ordered, ordered[1:])),
         "nonoverlapping exported function spans")
    text = raw[64:64 + text_size]
    counts = {row["name"]: 0 for row in records if row["kind"] == 1}
    relocations = []
    for index in range(call_count):
        offset, info, addend = RELOCATION.unpack_from(raw, relocations_at + index * 24)
        symbol, kind = info >> 32, info & 0xffffffff
        need(kind == 4 and addend == -4 and 2 <= symbol < 2 + len(records), "PLT32 type/addend/symbol")
        target = records[symbol - 2]
        need(target["kind"] == 1 and target["symbol"] == symbol, "CALL resolves a declared typed import")
        need(1 <= offset and offset + 4 <= len(text) and text[offset - 1] == 0xe8 and
             text[offset:offset + 4] == bytes(4), "unpatched E8 rel32 CALL")
        counts[target["name"]] += 1
        relocations.append({"record_index": index, "offset": offset, "symbol_index": symbol,
                            "symbol": target["name"], "type": kind, "addend": addend, "width": 4})
    intervals = sorted((row["offset"] - 1, row["offset"] + 4) for row in relocations)
    need(all(left[1] <= right[0] for left, right in zip(intervals, intervals[1:])), "complete CALL slots disjoint")
    need(counts == {row["name"]: row["calls"] for row in records if row["kind"] == 1}, "whole imported call tally")
    return {"identity": identity(raw), "text": identity(text), "metadata": identity(metadata),
            "records": records, "relocations": relocations, "export_spans": ordered,
            "complete_canonical_layout_checked": True, "complete_metadata_checked": True}


def typed_closure(objects):
    need(len(objects) == 32 and [row["index"] for row in objects] == list(range(32)), "exact ordered graph")
    need(sum(len(row["view"]["records"]) for row in objects) == 68, "68 complete ABI records")
    need(sum(len(row["view"]["relocations"]) for row in objects) == 42, "42 complete external CALL records")
    definitions = {}
    for obj in objects:
        for record in obj["view"]["records"]:
            if record["kind"] == 2:
                need(record["name"] not in definitions, "unique graph export: " + record["name"])
                definitions[record["name"]] = (obj["index"], record)
    links = []
    for obj in objects:
        for record in obj["view"]["records"]:
            if record["kind"] == 1:
                need(record["name"] in definitions, "unresolved typed import: " + record["name"])
                target_index, target = definitions[record["name"]]
                signature = lambda item: (item["parameters"], item["result"], item["effects"], item["contract"])
                need(signature(record) == signature(target), "exact consumer/provider signature: " + record["name"])
                need(target_index != obj["index"], "import and export must have distinct object owners")
                links.append({"consumer_index": obj["index"], "symbol": record["name"],
                              "provider_index": target_index, "parameters": record["parameters"],
                              "result": record["result"], "effects": record["effects"],
                              "contract": record["contract"], "calls": record["calls"]})
    need(sum(row["calls"] for row in links) == 42, "closed full CALL count")
    frame = definitions.get("native_vfs_frame_bridge")
    need(frame is not None and frame[0] == 26 and frame[1]["parameters"] == [7, 7, 7] and
         frame[1]["result"] == 3 and frame[1]["effects"] == 14, "new frame export owner and ABI")
    return {"closed": True, "objects": 32, "records": 68, "relocations": 42,
            "object_capacity": 32, "definitions": len(definitions), "typed_imports": links,
            "native_gate_called": False, "admission_status": "PREPARED_NOT_ADMITTED"}


def extent(raw, at, size):
    need(type(at) is int and type(size) is int and at >= 0 and size >= 0 and
         at <= len(raw) and size <= len(raw) - at, "bounded complete ELF extent")
    return raw[at:at + size]


def power2(value):
    return value > 0 and value & (value - 1) == 0


def parse_elf(raw, expected_type):
    need(type(raw) is bytes and 64 <= len(raw) <= MAX_FILE, "whole bounded ELF")
    values = ELF.unpack_from(raw)
    ident, kind, machine, version, entry, phoff, shoff, flags, ehsize, phsize, phnum, shsize, shnum, shstr = values
    need(ident[:7] == b"\x7fELF\x02\x01\x01" and ident[7] in (0, 3) and ident[8:] == bytes(8) and
         kind == expected_type and machine == 62 and version == 1 and flags == 0 and ehsize == 64,
         "fixed ELF64 little-endian x86-64 identity")
    need(shsize == 64 and 2 <= shnum <= 4096 and 0 < shstr < shnum and
         shoff >= 64 and shoff + shnum * 64 == len(raw), "complete ordinary section table through EOF")
    sections = []
    for index in range(shnum):
        row = SH.unpack_from(raw, shoff + 64 * index)
        name, typ, bits, address, offset, size, link, info, alignment, stride = row
        need(address < 1 << 47 and size <= MAX_FILE and
             (alignment in (0, 1) or power2(alignment)), "section bounds/alignment")
        need(not bits & 0x400, "no TLS section flag")
        if typ != 8:
            extent(raw, offset, size)
        else:
            need(size == 0, "gate profile has no nonempty NOBITS state")
        need(typ not in (14, 15, 16), "no constructor/destructor/preinit array section")
        need(not (typ in (4, 9, 19) and size), "no static or runtime relocation section payload")
        need(not (bits & 1 and bits & 4), "no writable executable section")
        sections.append({"index": index, "name_offset": name, "type": typ, "flags": bits,
                         "address": address, "offset": offset, "bytes": size, "link": link,
                         "info": info, "align": alignment, "stride": stride})
    need(SH.unpack_from(raw, shoff) == (0,) * 10, "complete null section")
    strings = sections[shstr]
    need(strings["type"] == 3 and strings["bytes"] > 0, "section string table")
    names_raw = extent(raw, strings["offset"], strings["bytes"])
    need(names_raw[:1] == b"\0" and names_raw[-1:] == b"\0", "whole terminated section string table")
    by_name = {}
    occupied = [(0, 64, "ELF header"), (shoff, len(raw), "section headers")]
    if expected_type == 1:
        need(entry == phoff == phnum == 0 and phsize in (0, 56), "relocatable object has no entry/program table")
    else:
        need(entry == 0 and phsize == 56 and 1 <= phnum <= 32 and phoff >= 64,
             "bounded shared-object program table and no executable entry")
        extent(raw, phoff, phnum * phsize)
        occupied.append((phoff, phoff + phnum * phsize, "program headers"))
    for section in sections:
        at = section["name_offset"]
        need(at < len(names_raw), "section name offset")
        end = names_raw.find(b"\0", at)
        need(end >= at, "terminated section name")
        name = names_raw[at:end].decode("ascii")
        need(name not in by_name, "unique section name")
        need(name not in (".init", ".fini", ".ctors", ".dtors", ".preinit_array", ".init_array", ".fini_array"),
             "no initializer or finalizer section name")
        section["name"] = name
        by_name[name] = section
        if section["bytes"] and section["type"] != 8:
            occupied.append((section["offset"], section["offset"] + section["bytes"], name))
        if section["flags"] & 4 and section["bytes"]:
            need(name == ".text" and section["type"] == 1 and section["flags"] == 6, "one AX code section")
    occupied.sort()
    need(all(left[1] <= right[0] for left, right in zip(occupied, occupied[1:])), "all section/header file extents disjoint")
    need(".text" in by_name and by_name[".text"]["bytes"] > 0 and
         by_name[".text"]["type"] == 1 and by_name[".text"]["flags"] == 6, "positive AX text")
    programs = []
    for index in range(phnum):
        typ, bits, offset, address, physical, size, memory, alignment = PH.unpack_from(raw, phoff + index * 56)
        need(bits & ~7 == 0 and 0 <= address < 1 << 47 and memory <= MAX_FILE and
             memory <= (1 << 47) - address and size <= memory, "bounded program flags and memory")
        extent(raw, offset, size)
        need(alignment in (0, 1) or power2(alignment), "program power-of-two alignment")
        if alignment > 1:
            need(address % alignment == offset % alignment, "program congruent alignment")
        need(typ in (0, 1, 2, 4, 6, 0x6474e550, 0x6474e551, 0x6474e552),
             "known inert/load/dynamic/stack/relro program type; no interpreter/TLS")
        need(not (bits & 1 and bits & 2), "no writable executable segment")
        programs.append({"index": index, "type": typ, "flags": bits, "offset": offset, "address": address,
                         "physical_address": physical, "file_bytes": size, "memory_bytes": memory, "align": alignment})
    return {"sections": by_name, "rows": sections, "programs": programs, "kind": kind}


def section_data(raw, section):
    need(section["type"] != 8, "file-backed data section")
    return extent(raw, section["offset"], section["bytes"])


def symbol_table(raw, parsed, name, typ):
    need(name in parsed["sections"], "required symbol table " + name)
    table = parsed["sections"][name]
    need(table["type"] == typ and table["stride"] == 24 and
         24 <= table["bytes"] <= 8192 * 24 and table["bytes"] % 24 == 0 and
         0 < table["link"] < len(parsed["rows"]), "complete bounded symbol table")
    count = table["bytes"] // 24
    need(1 <= table["info"] <= count, "symbol local/global boundary")
    strings = parsed["rows"][table["link"]]
    need(strings["type"] == 3, "symbol string table")
    names = section_data(raw, strings)
    need(names[:1] == b"\0" and names[-1:] == b"\0", "terminated symbol strings")
    rows, exports, seen = [], {}, set()
    for index in range(count):
        string_at, info, other, section_index, value, size = SYM.unpack_from(raw, table["offset"] + 24 * index)
        need(string_at < len(names), "bounded symbol name")
        end = names.find(b"\0", string_at)
        need(end >= string_at, "terminated symbol name")
        label = names[string_at:end].decode("ascii")
        binding, kind = info >> 4, info & 15
        need(binding in (0, 1, 2) and kind not in (6, 10) and other & ~3 == 0,
             "ordinary symbol binding; no TLS, IFUNC or reserved visibility")
        need((binding == 0) == (index < table["info"]), "complete symbol local/global ordering")
        if index == 0:
            need(SYM.unpack_from(raw, table["offset"]) == (0,) * 6, "complete null symbol")
        else:
            need(section_index != 0, "no undefined symbol or implicit dynamic dependency")
            need(section_index < len(parsed["rows"]) or section_index == 0xfff1, "ordinary defined symbol section")
        row = {"index": index, "name": label, "info": info, "visibility": other,
               "section_index": section_index, "value": value, "bytes": size}
        rows.append(row)
        if binding:
            need(kind == 2 and other == 0 and label and label not in seen, "only unique default-visible function exports")
            seen.add(label)
            text = parsed["sections"][".text"]
            base = 0 if parsed["kind"] == 1 else text["address"]
            need(section_index == text["index"] and base <= value < base + text["bytes"] and
                 size <= base + text["bytes"] - value, "export within whole bound text")
            exports[label] = {**row, "text_offset": value - base}
    return {"section": table, "strings": strings, "rows": rows, "exports": exports}


def mapped_file(parsed, address, size, *, writable=False, executable=False):
    need(0 <= address < 1 << 47 and 0 <= size <= MAX_FILE, "bounded mapped-file query")
    hits = []
    for row in parsed["programs"]:
        if row["type"] == 1 and row["address"] <= address and size <= row["file_bytes"] - (address - row["address"]):
            need(row["flags"] & 4 and (not writable or row["flags"] & 2) and
                 (not executable or row["flags"] & 1), "required mapping permissions")
            hits.append(row["offset"] + address - row["address"])
    need(len(hits) == 1, "one unambiguous complete file-backed LOAD mapping")
    return hits[0]


def verify_mappings(raw, parsed):
    loads = [row for row in parsed["programs"] if row["type"] == 1 and row["memory_bytes"]]
    need(loads and loads == sorted(loads, key=lambda row: row["address"]), "ascending nonempty LOAD segments")
    need(all(row["flags"] & 4 and row["address"] % PAGE == row["offset"] % PAGE for row in loads),
         "readable congruent page mappings")
    for left, right in zip(loads, loads[1:]):
        need(left["address"] + left["memory_bytes"] <= right["address"], "LOAD memory intervals do not overlap")
        left_end = (left["address"] + left["memory_bytes"] + PAGE - 1) & -PAGE
        right_start = right["address"] & -PAGE
        if left_end > right_start:
            need(left["flags"] == right["flags"] and
                 left["offset"] - left["address"] == right["offset"] - right["address"],
                 "no conflicting page mappings or aliases")
    text = parsed["sections"][".text"]
    executable = [row for row in loads if row["flags"] & 1]
    need(len(executable) == 1, "one executable mapping")
    code = executable[0]
    need((code["offset"], code["address"], code["file_bytes"], code["memory_bytes"], code["flags"]) ==
         (text["offset"], text["address"], text["bytes"], text["bytes"], 5), "whole RX mapping is exactly fixed text")
    stacks = [row for row in parsed["programs"] if row["type"] == 0x6474e551]
    need(len(stacks) == 1 and stacks[0]["flags"] == 6 and stacks[0]["file_bytes"] == stacks[0]["memory_bytes"] == 0,
         "explicit nonexecutable stack")
    for section in parsed["rows"]:
        if section["flags"] & 2 and section["bytes"]:
            need(mapped_file(parsed, section["address"], section["bytes"],
                             writable=bool(section["flags"] & 1), executable=bool(section["flags"] & 4)) == section["offset"],
                 "every allocated section has an exact complete file mapping")
    return {"loads": loads, "complete_RX_text": code, "nonexecutable_stack": stacks[0],
            "page_permissions_unambiguous": True}


def sysv_hash(name):
    value = 0
    for byte in name.encode("ascii"):
        value = (value << 4) + byte
        high = value & 0xf0000000
        if high:
            value ^= high >> 24
        value &= ~high
    return value & 0xffffffff


def gnu_hash(name):
    value = 5381
    for byte in name.encode("ascii"):
        value = (value * 33 + byte) & 0xffffffff
    return value


def check_hash_tables(raw, parsed, dynamic, symbols):
    rows = symbols["rows"]
    exports = symbols["exports"]
    observed = {}
    need(4 in dynamic or GNU_HASH in dynamic, "one known dynamic symbol hash table")
    if 4 in dynamic:
        section = parsed["sections"].get(".hash")
        need(section is not None and section["type"] == 5 and section["address"] == dynamic[4],
             "DT_HASH names whole SysV hash section")
        need(section["flags"] == 2 and mapped_file(parsed, section["address"], section["bytes"]) == section["offset"],
             "whole SysV hash is read from the exact loader mapping")
        data = section_data(raw, section)
        need(len(data) >= 8, "SysV hash header")
        buckets, chains = struct.unpack_from("<2I", data)
        need(1 <= buckets <= 8192 and chains == len(rows) and len(data) == 8 + 4 * (buckets + chains),
             "whole SysV table extents and dynsym count")
        table = struct.unpack_from("<" + "I" * (buckets + chains), data, 8)
        need(all(index < chains for index in table), "bounded SysV bucket and chain indices")
        covered = set()
        for bucket_index in range(buckets):
            cursor = table[bucket_index]
            while cursor:
                need(cursor not in covered and sysv_hash(rows[cursor]["name"]) % buckets == bucket_index,
                     "all SysV chains terminate uniquely in their correct bucket")
                covered.add(cursor)
                cursor = table[buckets + cursor]
        need(covered == {row["index"] for row in exports.values()}, "all dynamic exports occur exactly once in SysV hash chains")
        for label, target in exports.items():
            cursor, visited = table[sysv_hash(label) % buckets], set()
            found = None
            while cursor:
                need(cursor not in visited, "acyclic SysV hash lookup")
                visited.add(cursor)
                if rows[cursor]["name"] == label:
                    found = cursor
                    break
                cursor = table[buckets + cursor]
            need(found == target["index"], "exact SysV dynamic export lookup")
        observed["sysv"] = {"identity": identity(data), "buckets": buckets, "chains": chains, "all_exports_reachable": True}
    if GNU_HASH in dynamic:
        section = parsed["sections"].get(".gnu.hash")
        need(section is not None and section["type"] == 0x6ffffff6 and section["address"] == dynamic[GNU_HASH],
             "DT_GNU_HASH names whole GNU hash section")
        need(section["flags"] == 2 and mapped_file(parsed, section["address"], section["bytes"]) == section["offset"],
             "whole GNU hash is read from the exact loader mapping")
        data = section_data(raw, section)
        need(len(data) >= 16, "GNU hash header")
        buckets, first_symbol, bloom_count, shift = struct.unpack_from("<4I", data)
        need(1 <= buckets <= 8192 and 1 <= first_symbol <= len(rows) and
             power2(bloom_count) and bloom_count <= 8192 and shift < 32, "bounded GNU hash header")
        chain_count = len(rows) - first_symbol
        need(len(data) == 16 + 8 * bloom_count + 4 * buckets + 4 * chain_count, "complete GNU hash extent")
        bloom = struct.unpack_from("<" + "Q" * bloom_count, data, 16)
        bucket_at = 16 + 8 * bloom_count
        bucket_values = struct.unpack_from("<" + "I" * buckets, data, bucket_at)
        chain_at = bucket_at + 4 * buckets
        chain_values = struct.unpack_from("<" + "I" * chain_count, data, chain_at)
        need(all(value == 0 or first_symbol <= value < len(rows) for value in bucket_values), "bounded GNU buckets")
        covered = set()
        for bucket_index, start in enumerate(bucket_values):
            cursor = start
            while cursor:
                need(first_symbol <= cursor < len(rows) and cursor not in covered, "all GNU chains terminate without aliases")
                covered.add(cursor)
                value = gnu_hash(rows[cursor]["name"])
                hashed = chain_values[cursor - first_symbol]
                need(value % buckets == bucket_index and (hashed | 1) == (value | 1), "every complete GNU chain hash matches its symbol and bucket")
                if hashed & 1:
                    break
                cursor += 1
        need(covered == {row["index"] for row in exports.values()}, "all dynamic exports occur exactly once in GNU hash chains")
        for label, target in exports.items():
            value = gnu_hash(label)
            word = bloom[(value // 64) & (bloom_count - 1)]
            need(word & (1 << (value % 64)) and word & (1 << ((value >> shift) % 64)), "GNU bloom admits exact export")
            cursor = bucket_values[value % buckets]
            found = None
            while cursor:
                need(first_symbol <= cursor < len(rows), "bounded terminating GNU chain")
                hashed = chain_values[cursor - first_symbol]
                if (hashed | 1) == (value | 1) and rows[cursor]["name"] == label:
                    found = cursor
                    break
                if hashed & 1:
                    break
                cursor += 1
            need(found == target["index"], "exact GNU dynamic export lookup")
        observed["gnu"] = {"identity": identity(data), "buckets": buckets, "first_symbol": first_symbol,
                           "bloom_words": bloom_count, "shift": shift, "all_exports_reachable": True}
    return observed


def dynamic_profile(raw, parsed, symbols):
    sections = [row for row in parsed["rows"] if row["type"] == 6]
    programs = [row for row in parsed["programs"] if row["type"] == 2]
    need(len(sections) == len(programs) == 1, "one SHT_DYNAMIC/PT_DYNAMIC pair")
    section, program = sections[0], programs[0]
    need(section["name"] == ".dynamic" and section["stride"] == 16 and
         16 <= section["bytes"] <= 4096 and section["bytes"] % 16 == 0 and
         section["link"] == symbols["strings"]["index"], "whole bounded dynamic section linked to dynstr")
    need((program["offset"], program["address"], program["file_bytes"], program["memory_bytes"]) ==
         (section["offset"], section["address"], section["bytes"], section["bytes"]) and
         not program["flags"] & 1 and
         mapped_file(parsed, section["address"], section["bytes"]) == section["offset"],
         "whole dynamic section equals file-backed dynamic segment")
    allowed = {int(tag) for tag in POLICY["allowed_dynamic_tags"]}
    data = section_data(raw, section)
    tags, entries, ended = {}, [], False
    for at in range(0, len(data), 16):
        tag, value = DYN.unpack_from(data, at)
        if ended:
            need(tag == value == 0, "complete dynamic padding after DT_NULL")
            continue
        if tag == 0:
            need(value == 0, "canonical zero DT_NULL")
            ended = True
            continue
        need(tag in allowed and tag not in tags, "only known unique nonexecuting dynamic tags")
        tags[tag] = value
        entries.append({"tag": tag, "name": POLICY["allowed_dynamic_tags"][str(tag)], "value": value})
    need(ended and {5, 6, 10, 11} <= set(tags), "terminated complete dynamic symbol descriptors")
    need(tags[5] == symbols["strings"]["address"] and tags[10] == symbols["strings"]["bytes"] and
         tags[6] == symbols["section"]["address"] and tags[11] == 24, "exact whole dynamic strings/symbol table binding")
    need(mapped_file(parsed, tags[5], tags[10]) == symbols["strings"]["offset"] and
         mapped_file(parsed, tags[6], symbols["section"]["bytes"]) == symbols["section"]["offset"],
         "dynamic string/symbol extents wholly mapped")
    need(tags.get(30, 0) & ~POLICY["allowed_DT_FLAGS_bits"] == 0 and
         tags.get(FLAGS_1, 0) & ~POLICY["allowed_DT_FLAGS_1_bits"] == 0, "no textrel/TLS/origin/extra dynamic flags")
    need(16 not in tags or tags[16] == 0, "canonical DT_SYMBOLIC marker")
    need(24 not in tags or tags[24] == 0, "canonical DT_BIND_NOW marker")
    need(16 in tags or tags.get(30, 0) & 2, "original symbolic local binding")
    hashes = check_hash_tables(raw, parsed, tags, symbols)
    for section_name, tag in ((".hash", 4), (".gnu.hash", GNU_HASH)):
        if section_name in parsed["sections"] and parsed["sections"][section_name]["bytes"]:
            need(tag in tags, "all dynamic hash sections accounted for")
    return {"entries": entries, "whole_dynamic": identity(data), "hash_tables": hashes,
            "needed_libraries": [], "constructors": [], "finalizers": [], "runtime_relocations": [],
            "symbolic_binding": True, "all_dynamic_semantics_accounted_for": True}


def code_padding(raw):
    """Accept only complete inert x86 NOPs in the minimal alignment gap."""
    need(type(raw) is bytes and len(raw) <= 15, "bounded inter-object text alignment")
    reachable = {0}
    for at in range(len(raw)):
        if at in reachable:
            for nop in NOP_ENCODINGS:
                if raw.startswith(nop, at):
                    reachable.add(at + len(nop))
    need(len(raw) in reachable, "all text alignment bytes are complete known inert NOPs")
    return identity(raw)


def image_section_profile(raw, parsed):
    """A deliberately narrow ld-shared profile for text-only canonical inputs."""
    required = {
        ".text": (1, 6), ".hia.abi": (1, 0), ".symtab": (2, 0),
        ".strtab": (3, 0), ".shstrtab": (3, 0), ".dynsym": (11, 2),
        ".dynstr": (3, 2), ".dynamic": (6, 3),
    }
    optional = {".hash": (5, 2), ".gnu.hash": (0x6ffffff6, 2)}
    empty = {".data": (1, 3), ".bss": (8, 3), ".eh_frame": (1, 2),
             ".got": (1, 3), ".got.plt": (1, 3), ".note.GNU-stack": (1, 0)}
    sections = parsed["sections"]
    need(set(required) <= set(sections) and
         set(sections) <= {""} | set(required) | set(optional) | set(empty),
         "exact known linked-image sections; no extra code/data/note mechanism")
    for name, section in sections.items():
        if not name:
            continue
        expected = required.get(name, optional.get(name, empty.get(name)))
        need((section["type"], section["flags"]) == expected, "section type/permissions: " + name)
        need(section["align"] in (0, 1) or section["align"] <= (2 << 20),
             "bounded section alignment")
        alignment = max(1, section["align"])
        if section["bytes"]:
            need(section["offset"] % alignment == 0 and
                 (not section["flags"] & 2 or section["address"] % alignment == 0),
                 "complete section file/virtual alignment")
        if name in empty:
            need(section["bytes"] == 0, "no additional linked data or runtime state")
        if section["flags"] & 2:
            need(section["address"] + section["bytes"] <= 32 << 20, "bounded allocated section virtual extent")
        if not section["flags"] & 2:
            need(section["address"] == 0, "nonallocated metadata has no runtime address")
    need(sections[".text"]["align"] == 16 and sections[".text"]["stride"] == 0 and
         sections[".text"]["link"] == sections[".text"]["info"] == 0, "whole ordinary text shape")
    need(sections[".hia.abi"]["align"] == 8 and sections[".hia.abi"]["stride"] == 0 and
         sections[".hia.abi"]["link"] == sections[".hia.abi"]["info"] == 0, "concatenated nonallocated typed ABI shape")
    need(sections[".dynsym"]["bytes"] <= 69 * 24 and sections[".symtab"]["bytes"] <= 256 * 24 and
         sections[".dynstr"]["bytes"] <= 16384 and sections[".strtab"]["bytes"] <= 32768 and
         sections[".shstrtab"]["bytes"] <= 4096, "bounded complete linked symbol/name data")
    need(ELF.unpack_from(raw)[13] == sections[".shstrtab"]["index"], "exact section-name table header binding")
    for name in (".strtab", ".shstrtab", ".dynstr"):
        section = sections[name]
        need(section["align"] == 1 and section["stride"] == section["link"] == section["info"] == 0,
             "complete ordinary string table descriptor")
    need(sections[".symtab"]["align"] == sections[".dynsym"]["align"] == 8,
         "aligned complete ELF64 symbol tables")
    for name in optional:
        if name in sections:
            section = sections[name]
            need(section["link"] == sections[".dynsym"]["index"] and section["info"] == 0 and
                 section["stride"] == (4 if name == ".hash" else 0), "complete dynamic hash section descriptor")
    need(sections[".dynsym"]["link"] == sections[".dynstr"]["index"] and
         sections[".symtab"]["link"] == sections[".strtab"]["index"] and
         sections[".dynsym"]["info"] == 1, "exact symbol tables and only null local dynamic symbol")
    loads = [row for row in parsed["programs"] if row["type"] == 1 and row["memory_bytes"]]
    need(loads and min(row["address"] for row in loads) == 0 and
         max(row["address"] + row["memory_bytes"] for row in loads) <= 32 << 20,
         "bounded complete virtual image beginning at zero")
    need(all(row["align"] <= 2 << 20 and row["file_bytes"] == row["memory_bytes"]
             for row in parsed["programs"] if row["type"] == 1),
         "bounded LOAD alignment and no unbacked allocation")
    allowed = {1, 2, 6, 0x6474e551, 0x6474e552}
    need(all(row["type"] in allowed for row in parsed["programs"]),
         "no interpreter/TLS/note/unwind/unknown program-header side channel")
    relro = [row for row in parsed["programs"] if row["type"] == 0x6474e552]
    phdr = [row for row in parsed["programs"] if row["type"] == 6]
    need(len(relro) <= 1 and len(phdr) <= 1, "unique optional RELRO/PHDR descriptors")
    for row in relro:
        need(row["flags"] == 4 and 0 < row["file_bytes"] == row["memory_bytes"] and
             mapped_file(parsed, row["address"], row["file_bytes"], writable=True) == row["offset"],
             "RELRO lies completely in one owned writable file mapping")
    for row in phdr:
        header = ELF.unpack_from(raw)
        need(row["flags"] == 4 and row["offset"] == header[5] and
             row["file_bytes"] == row["memory_bytes"] == header[10] * 56 and
             mapped_file(parsed, row["address"], row["file_bytes"]) == row["offset"],
             "PHDR describes exactly the mapped complete program table")
    return {"section_whitelist_checked": True, "virtual_image_bound_bytes": 32 << 20,
            "relro": relro, "program_table_mapping": phdr}


def complete_symbol_semantics(parsed, table, names, *, dynamic):
    need(set(table["exports"]) == names, "exact complete typed export set")
    if dynamic:
        need(len(table["rows"]) == 1 + len(names) and table["section"]["info"] == 1,
             "every nonnull dynamic symbol is one declared function")
    for row in table["rows"][1:]:
        binding, kind = row["info"] >> 4, row["info"] & 15
        if binding:
            need(row["info"] == 18 and row["visibility"] == 0 and row["bytes"] > 0,
                 "positive ordinary global function, not weak/IFUNC/TLS")
            continue
        need(not dynamic and kind in (0, 1, 3, 4), "only inert local static symbol kinds")
        if kind == 4:
            need(row["section_index"] == 0xfff1 and row["value"] == row["bytes"] == 0,
                 "inert absolute file symbol")
            continue
        need(0 < row["section_index"] < len(parsed["rows"]), "local symbol belongs to an actual section")
        section = parsed["rows"][row["section_index"]]
        need(section["address"] <= row["value"] <= section["address"] + section["bytes"] and
             row["bytes"] <= section["address"] + section["bytes"] - row["value"],
             "complete local symbol address and extent")
        if kind == 3:
            need(row["name"] == "" and row["bytes"] == 0, "canonical local section symbol")
        if kind == 1:
            need(row["name"] == "_DYNAMIC" and section["name"] == ".dynamic" and
                 row["value"] == section["address"] and row["bytes"] in (0, section["bytes"]),
                 "only the inert local dynamic-array object")


def ordered_objects(objects, candidate_identity):
    need(type(objects) is tuple and len(objects) == 32 and
         all(type(raw) is bytes and 576 <= len(raw) <= OBJECT_LIMIT for raw in objects) and
         sum(map(len, objects)) <= OBJECT_TOTAL_LIMIT, "complete bounded exact32-object tuple")
    need(type(candidate_identity) is dict and set(candidate_identity) == {"bytes", "sha256", "git_blob"},
         "explicit externally pinned full candidate identity")
    candidate_identity = exact_id(candidate_identity)
    need(identity(objects[26]) == candidate_identity, "whole candidate equals the external fixed identity")
    pins = {row["index"]: row for row in PROVIDER_PINS}
    need(sorted(pins) == [index for index in range(32) if index != 26], "fixed31 original provider order")
    rows, sources, metadata = [], [], []
    for index, raw in enumerate(objects):
        view = object_view(raw)
        if index == 26:
            need(view["metadata"] == CANDIDATE_METADATA, "exact complete1952 wait4 candidate metadata")
            role = "wait4-nochild-frame-candidate"
        else:
            fixed = pins[index]
            need(view["identity"]["bytes"] == fixed["bytes"] and
                 view["identity"]["sha256"] == fixed["sha256"] and
                 view["text"]["sha256"] == fixed["original_text_sha256"],
                 "whole fixed provider and original text identity at index " + str(index))
            role = fixed["role"]
        rows.append({"index": index, "role": role, "view": view})
        sources.append(raw[64:64 + view["text"]["bytes"]])
        table = ELF_HEADER.unpack_from(raw)[6]
        section = SECTION.unpack_from(raw, table + 7 * 64)
        metadata.append(raw[section[4]:section[4] + section[5]])
    graph = typed_closure(rows)
    need(sum(len(rows[index]["view"]["records"]) for index in pins) == 62 and
         sum(len(rows[index]["view"]["relocations"]) for index in pins) == 36 and
         len(rows[26]["view"]["records"]) == len(rows[26]["view"]["relocations"]) == 6,
         "unchanged31 providers62 records36 calls plus candidate6 records6 calls")
    return rows, sources, metadata, graph


def inspect_ordinary32_image(objects, linked_raw, *, candidate_identity):
    """Check complete bytes; caller owns candidate provenance and future loading."""
    need(type(linked_raw) is bytes and 64 <= len(linked_raw) <= MAX_FILE,
         "complete bounded linked image bytes")
    rows, sources, metadata, graph = ordered_objects(objects, candidate_identity)
    shared = parse_elf(linked_raw, 3)
    section_profile = image_section_profile(linked_raw, shared)
    mappings = verify_mappings(linked_raw, shared)
    symbols = symbol_table(linked_raw, shared, ".symtab", 2)
    dynamic_symbols = symbol_table(linked_raw, shared, ".dynsym", 11)
    definitions = {}
    for row in rows:
        for span in row["view"]["export_spans"]:
            need(span["name"] not in definitions, "unique object export anchor")
            definitions[span["name"]] = {"object_index": row["index"], **span}
    names = set(definitions)
    complete_symbol_semantics(shared, symbols, names, dynamic=False)
    complete_symbol_semantics(shared, dynamic_symbols, names, dynamic=True)
    dynamic = dynamic_profile(linked_raw, shared, dynamic_symbols)
    need(all(row["flags"] == 6 for row in shared["programs"] if row["type"] == 2),
         "ordinary read/write nonexecutable dynamic segment")
    text_section = shared["sections"][".text"]
    text = section_data(linked_raw, text_section)
    text_address = text_section["address"]
    for name in sorted(names):
        static, dyn = symbols["exports"][name], dynamic_symbols["exports"][name]
        need(all(static[key] == dyn[key] for key in
                 ("name", "info", "visibility", "section_index", "value", "bytes", "text_offset")),
             "every dynamic export equals the complete static symbol: " + name)
        need(static["bytes"] == definitions[name]["bytes"], "original exported function size: " + name)
    bindings, exports, calls, paddings = [], [], [], []
    cursor = 0
    for index, (row, source) in enumerate(zip(rows, sources)):
        view = row["view"]
        anchor = view["export_spans"][0]
        base = symbols["exports"][anchor["name"]]["value"] - anchor["offset"]
        start = base - text_address
        expected_start = (cursor + 15) & ~15
        need(start == expected_start and 0 <= start <= len(text) and len(source) <= len(text) - start,
             "complete object text follows exact original order and minimal16-byte alignment")
        padding = text[cursor:start]
        padding_id = code_padding(padding)
        if padding:
            paddings.append({"text_offset": cursor, "bytes": len(padding), "identity": padding_id,
                             "only_complete_inert_NOPs": True})
        object_exports = []
        for span in view["export_spans"]:
            linked = symbols["exports"][span["name"]]
            need(linked["value"] == base + span["offset"] and linked["bytes"] == span["bytes"],
                 "every original object export anchors the same complete text placement")
            exported = {"name": span["name"], "text_offset": linked["value"] - text_address,
                        "bytes": span["bytes"], "linked_address": linked["value"], "object_index": index}
            object_exports.append(exported)
            exports.append(exported)
        expected = bytearray(source)
        object_calls = []
        for relocation in view["relocations"]:
            name, offset = relocation["symbol"], relocation["offset"]
            target = dynamic_symbols["exports"][name]["value"]
            place = base + offset
            displacement = target + relocation["addend"] - place
            need(-(1 << 31) <= displacement < 1 << 31, "signed32 complete direct CALL equation")
            need(source[offset - 1] == 0xe8 and source[offset:offset + 4] == bytes(4),
                 "only original declared unpatched E8 operand")
            struct.pack_into("<i", expected, offset, displacement)
            call = {"consumer_index": index, "provider_index": definitions[name]["object_index"],
                    "name": name, "object_offset": offset, "text_offset": start + offset,
                    "place": place, "target": target, "addend": -4, "type": 4, "width": 4,
                    "displacement": displacement}
            object_calls.append(call)
            calls.append(call)
        linked_text = text[start:start + len(source)]
        need(linked_text == bytes(expected), "whole object text differs only at exact declared rel32 operands")
        bindings.append({"index": index, "role": row["role"], "object": view["identity"],
                         "original_text": view["text"], "linked_text": identity(linked_text),
                         "metadata": view["metadata"], "linked_address": base, "text_offset": start,
                         "exports": object_exports, "relocations": object_calls,
                         "only_declared_rel32_fields_changed": True})
        cursor = start + len(source)
    tail = text[cursor:]
    need(not tail or len(text) == (cursor + 15) & ~15, "no trailing extra text outside minimal final alignment")
    tail_id = code_padding(tail)
    if tail:
        paddings.append({"text_offset": cursor, "bytes": len(tail), "identity": tail_id,
                         "only_complete_inert_NOPs": True})
    expected_metadata = b"".join(metadata)
    linked_metadata = section_data(linked_raw, shared["sections"][".hia.abi"])
    need(len(expected_metadata) == 32 * 32 + 68 * 320 == 22784 and
         linked_metadata == expected_metadata, "whole32 ordered complete ABI sections concatenate exactly")
    need(len(bindings) == 32 and len(calls) == 42 and len(exports) == graph["definitions"] and
         len({row["name"] for row in exports}) == len(exports), "complete32/68/42 graph output binding")
    frame = [row for row in exports if row["name"] == FRAME_ENTRY]
    need(len(frame) == 1 and frame[0]["object_index"] == 26, "single exact candidate frame entry")
    allocated = [{"name": section["name"], "flags": section["flags"], "file_offset": section["offset"],
                  "virtual_address": section["address"], "identity": identity(section_data(linked_raw, section))}
                 for section in shared["rows"] if section["flags"] & 2 and section["bytes"]]
    return {
        "schema": "heptakernel.ordinary32-linked-image-data-check.v1",
        "status": "LINKED_IMAGE_DATA_PROFILE_PASS",
        "shared": identity(linked_raw), "whole_text": identity(text),
        "whole_text_file_offset": text_section["offset"],
        "whole_text_virtual_address": text_address,
        "ordered_object_identities": [row["view"]["identity"] for row in rows],
        "counts": {"objects": 32, "records": 68, "relocations": 42, "object_capacity": 32},
        "graph": graph, "exports": sorted(exports, key=lambda row: row["name"]),
        "frame_entry": frame[0], "object_bindings": bindings,
        "complete_relocation_bindings": calls, "text_padding": paddings,
        "whole_concatenated_metadata": identity(linked_metadata),
        "metadata_file_offset": shared["sections"][".hia.abi"]["offset"],
        "metadata_per_object": [identity(value) for value in metadata],
        "mappings": mappings, "dynamic": dynamic, "section_profile": section_profile,
        "allocated_sections": allocated, "shared_sections": shared["rows"],
        "complete_objects_read_and_hashed": True, "all_export_anchors_checked": True,
        "whole_text_and_only_declared_patches_checked": True,
        "all_text_bytes_accounted_for": True, "complete_metadata_concatenation_checked": True,
        "ELF_load_semantics_checked": True,
        "external_candidate_identity": exact_id(candidate_identity),
        "candidate_campaign_provenance_checked_here": False,
        "preparation_receipt_checked_here": False, "linker_command_observed_here": False,
        "loaded_text_and_addresses_checked_here": False, "image_loaded": False,
        "gate_loaded": False, "gate_calls": 0, "compiler_calls": 0, "linker_calls": 0,
        "native_calls": 0, "native_fixture_calls": 0, "guest_calls": 0,
        "real_VFS_32_objects_qualified": False, "default_runtime_adopted": False,
        "runtime_qualified": False, "full_linux_acceptance": "HOLD",
        "future_worker_requirements": [
            "Bind this full checker source and all external candidate/preparation identities before invoking it.",
            "Match all32 ordered object identities to the independently admitted bundle/gate graph.",
            "Retain original linker argv/identity, full outputs and terminal/ownership evidence without retry.",
            "Load only the exact checked immutable image bytes; verify mapping identity and permissions.",
            "Before and after native use, bind whole loaded text and every dynamic export address.",
            "Bind live disjoint allocations, full64 returns, complete root/canary comparisons and first failure.",
        ],
    }
