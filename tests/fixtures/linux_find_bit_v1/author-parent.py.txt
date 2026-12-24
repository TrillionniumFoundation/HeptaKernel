#!/usr/bin/env python3
"""Deterministic HIA/ABI author for prefix-only pinned-Linux kstrtobool."""
import argparse
import hashlib
import json
import re
import stat
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = "src/linux_kstrtobool_v1.hepta"
ABI = "compatibility/native-linux-kstrtobool-v1-abi.json"
LINUX_LOCK = "compatibility/native-linux-kstrtobool-v1-linux-source-lock.json"
EXPORT = "native_linux_kstrtobool_v1"
EXPORTS = (EXPORT,)
CORE_PATHS = (
    SOURCE, ABI, LINUX_LOCK, "tools/author_linux_kstrtobool_v1.py",
    "tests/linux_kstrtobool_v1_reference.py", "tests/linux_kstrtobool_v1_cases.py",
    "tests/linux_kstrtobool_v1_text.py", "tests/test_linux_kstrtobool_v1.py",
    "docs/native-linux-kstrtobool-v1.md",
)

PINS = json.loads(r'''[
  {
    "bytes": 14368,
    "git_blob": "bac1c057e1b0daade671176d252c0e4a1ae73c89",
    "mode": 420,
    "path": "tests/linux_reference/kstrtobool_locked/lib/kstrtox.c",
    "sha256": "b2b52e31906d7a0e7231d5abf4713a13c91bf398ffa39fcc0ea937187cb606e8"
  },
  {
    "bytes": 6840,
    "git_blob": "b41b9736886ff043f13bceb676e829603f128548",
    "mode": 420,
    "path": "tests/linux_reference/kstrtobool_locked/include/linux/kstrtox.h",
    "sha256": "5f3dec3121a7aa0d1ae3ad9b7001f502bb056a136e2f2e296c408fd6cabea171"
  },
  {
    "bytes": 7039,
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420,
    "path": "tests/linux_reference/kstrtobool_locked/include/linux/types.h",
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6"
  },
  {
    "bytes": 1481,
    "git_blob": "8b0c754bab02562b28ac7e7a539c7652764cdbb7",
    "mode": 420,
    "path": "tests/linux_reference/kstrtobool_locked/include/linux/errno.h",
    "sha256": "e49469284a3014e6cbca27f852a75e4e540818d38b33edff7eb2c4fe8dd268c6"
  },
  {
    "bytes": 23,
    "git_blob": "70f2bd34e3354bc551ae6d0481f752c642ad6a40",
    "mode": 420,
    "path": "tests/linux_reference/kstrtobool_locked/include/uapi/linux/errno.h",
    "sha256": "a47fb2f49bce0546a1e88805cec954338abb1b2ac87de042166e8e3a74b23261"
  },
  {
    "bytes": 1612,
    "git_blob": "9653140bff92dd2ee5a261a66dfe6c5687c3e956",
    "mode": 420,
    "path": "tests/linux_reference/kstrtobool_locked/include/uapi/asm-generic/errno-base.h",
    "sha256": "2c148e92b8318deeb767fabd60822113e575ee664ff09a1873aed8f7a495793c"
  },
  {
    "bytes": 5826,
    "git_blob": "bd78e69e0a43f190dffb9870e9cc68d5391f2b8d",
    "mode": 420,
    "path": "tests/linux_reference/kstrtobool_locked/include/uapi/asm-generic/errno.h",
    "sha256": "66a5ad60566fdd62e41701bcfc42bfeca5e5696ad1d47d78981575e0c51622be"
  },
  {
    "bytes": 6009,
    "git_blob": "e1851c50c89b521437492c28b18c966e23fd08d6",
    "mode": 420,
    "path": "tests/linux_reference/kstrtobool_locked/include/linux/stddef.h",
    "sha256": "be64ec13fdb2d724c1830ebcd04854612ccab9593e2d829011c8352f73a378b2"
  },
  {
    "bytes": 4436,
    "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f",
    "mode": 420,
    "path": "compatibility/hia-link-disjoint-toolchain-lock.json",
    "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04"
  },
  {
    "bytes": 18285,
    "git_blob": "62f83a92a418104e354504fdd6a48ee9caddffc3",
    "mode": 420,
    "path": "tests/fixtures/linux_kstrtobool_v1/typed-parent.py.txt",
    "sha256": "8306afd641b764dc4e60ef1a5d5e84fff49334a5f74d66c60070f4ae6693f654"
  }
]''')
LINUX_LOCK_BYTES = "{\n  \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n  \"entry\": \"lib/kstrtox.c:kstrtobool\",\n  \"files\": [\n    {\n      \"bytes\": 14368,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"bac1c057e1b0daade671176d252c0e4a1ae73c89\",\n      \"local_path\": \"tests/linux_reference/kstrtobool_locked/lib/kstrtox.c\",\n      \"mode\": 420,\n      \"repository\": \"gregkh/linux\",\n      \"sha256\": \"b2b52e31906d7a0e7231d5abf4713a13c91bf398ffa39fcc0ea937187cb606e8\",\n      \"upstream_path\": \"lib/kstrtox.c\"\n    },\n    {\n      \"bytes\": 6840,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"b41b9736886ff043f13bceb676e829603f128548\",\n      \"local_path\": \"tests/linux_reference/kstrtobool_locked/include/linux/kstrtox.h\",\n      \"mode\": 420,\n      \"repository\": \"gregkh/linux\",\n      \"sha256\": \"5f3dec3121a7aa0d1ae3ad9b7001f502bb056a136e2f2e296c408fd6cabea171\",\n      \"upstream_path\": \"include/linux/kstrtox.h\"\n    },\n    {\n      \"bytes\": 7039,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"53e0adca4b9fb516e5b7bbcaadeced855fa567b2\",\n      \"local_path\": \"tests/linux_reference/kstrtobool_locked/include/linux/types.h\",\n      \"mode\": 420,\n      \"repository\": \"gregkh/linux\",\n      \"sha256\": \"d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6\",\n      \"upstream_path\": \"include/linux/types.h\"\n    },\n    {\n      \"bytes\": 1481,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"8b0c754bab02562b28ac7e7a539c7652764cdbb7\",\n      \"local_path\": \"tests/linux_reference/kstrtobool_locked/include/linux/errno.h\",\n      \"mode\": 420,\n      \"repository\": \"gregkh/linux\",\n      \"sha256\": \"e49469284a3014e6cbca27f852a75e4e540818d38b33edff7eb2c4fe8dd268c6\",\n      \"upstream_path\": \"include/linux/errno.h\"\n    },\n    {\n      \"bytes\": 23,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"70f2bd34e3354bc551ae6d0481f752c642ad6a40\",\n      \"local_path\": \"tests/linux_reference/kstrtobool_locked/include/uapi/linux/errno.h\",\n      \"mode\": 420,\n      \"repository\": \"gregkh/linux\",\n      \"sha256\": \"a47fb2f49bce0546a1e88805cec954338abb1b2ac87de042166e8e3a74b23261\",\n      \"upstream_path\": \"include/uapi/linux/errno.h\"\n    },\n    {\n      \"bytes\": 1612,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"9653140bff92dd2ee5a261a66dfe6c5687c3e956\",\n      \"local_path\": \"tests/linux_reference/kstrtobool_locked/include/uapi/asm-generic/errno-base.h\",\n      \"mode\": 420,\n      \"repository\": \"gregkh/linux\",\n      \"sha256\": \"2c148e92b8318deeb767fabd60822113e575ee664ff09a1873aed8f7a495793c\",\n      \"upstream_path\": \"include/uapi/asm-generic/errno-base.h\"\n    },\n    {\n      \"bytes\": 5826,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"bd78e69e0a43f190dffb9870e9cc68d5391f2b8d\",\n      \"local_path\": \"tests/linux_reference/kstrtobool_locked/include/uapi/asm-generic/errno.h\",\n      \"mode\": 420,\n      \"repository\": \"gregkh/linux\",\n      \"sha256\": \"66a5ad60566fdd62e41701bcfc42bfeca5e5696ad1d47d78981575e0c51622be\",\n      \"upstream_path\": \"include/uapi/asm-generic/errno.h\"\n    },\n    {\n      \"bytes\": 6009,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"e1851c50c89b521437492c28b18c966e23fd08d6\",\n      \"local_path\": \"tests/linux_reference/kstrtobool_locked/include/linux/stddef.h\",\n      \"mode\": 420,\n      \"repository\": \"gregkh/linux\",\n      \"sha256\": \"be64ec13fdb2d724c1830ebcd04854612ccab9593e2d829011c8352f73a378b2\",\n      \"upstream_path\": \"include/linux/stddef.h\"\n    }\n  ],\n  \"linux\": {\n    \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n    \"repository\": \"gregkh/linux\",\n    \"version\": \"7.3.4\"\n  },\n  \"private_dependencies\": [],\n  \"profile\": {\n    \"boolean_source\": \"include/linux/types.h typedef _Bool bool; include/linux/stddef.h false=0/true=1\",\n    \"byte_bits\": 8,\n    \"host_abi\": \"x86-64 LP64\",\n    \"output_encoding\": \"Explicit one-byte canonical0/1 view adaptation, not a C bool ABI exposure.\",\n    \"reference_bound\": \"Only the first byte, and second byte for o/O, is inspected. No NUL scan or complete-token condition is added.\"\n  },\n  \"schema\": \"heptakernel.linux-kstrtobool-v1-source-lock.v1\",\n  \"scope\": \"Complete selected upstream semantic/declaration/bool/errno files, not a preprocessed whole-kernel include closure.\"\n}\n"
ABI_BYTES = "{\n  \"admission_order\": [\n    \"output length exactly1 before input loads\",\n    \"captured nonempty before the first load\",\n    \"raw digit0/1 match before ASCII letter case folding\",\n    \"classify the first byte; only o/O checks second-byte extent and loads it\",\n    \"one canonical output byte store on success\"\n  ],\n  \"commit\": \"One byte store after complete admission and successful prefix selection; no hardware-atomic publication claim.\",\n  \"default_runtime_integrated\": false,\n  \"expected_metadata_bytes\": 352,\n  \"export_count\": 1,\n  \"exports\": [\n    {\n      \"effect_mask\": 14,\n      \"effects\": [\n        \"read\",\n        \"write\",\n        \"trap\"\n      ],\n      \"metadata_contract\": 1,\n      \"name\": \"native_linux_kstrtobool_v1\",\n      \"parameter_codes\": [\n        6,\n        7\n      ],\n      \"parameters\": [\n        \"captured:readbuf\",\n        \"output:mutbuf\"\n      ],\n      \"result\": \"u64\",\n      \"result_code\": 1,\n      \"scalar_register_words\": 4\n    }\n  ],\n  \"failure_preserves_entire_output_root\": true,\n  \"full_linux_acceptance\": \"HOLD\",\n  \"import_count\": 0,\n  \"imports\": [],\n  \"input_domain\": \"Stable disjoint resident input/output byte views. Empty capture refuses; only o/O additionally requires a second captured byte.\",\n  \"input_is_readonly\": true,\n  \"linux_reference\": {\n    \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n    \"lock\": \"compatibility/native-linux-kstrtobool-v1-linux-source-lock.json\"\n  },\n  \"linux_source_lock\": \"compatibility/native-linux-kstrtobool-v1-linux-source-lock.json\",\n  \"metadata_contract\": 1,\n  \"output\": {\n    \"byte_order\": \"little\",\n    \"bytes\": 1,\n    \"failure_errno\": {\n      \"invalid\": -22\n    },\n    \"failure_return_u64\": {\n      \"invalid\": \"18446744073709551594\"\n    },\n    \"layout\": [\n      {\n        \"bytes\": 1,\n        \"name\": \"canonical_boolean\",\n        \"offset\": 0,\n        \"values\": [\n          0,\n          1\n        ]\n      }\n    ],\n    \"success_status\": 0\n  },\n  \"preconditions\": [\n    \"Complete views are resident and stable for the call.\",\n    \"Output is exclusively mutable and physically disjoint from captured input.\",\n    \"No live user pointer, fault handling, concurrent mutation, retained view or ownership transfer is modeled.\"\n  ],\n  \"profile\": \"hepta.hia.program.disjoint.v1\",\n  \"qualification\": {\n    \"new_guest_boots\": 0,\n    \"new_hia_compilations\": 0,\n    \"new_library_loads\": 0,\n    \"new_native_calls\": 0,\n    \"stage\": \"unexecuted_source_candidate\"\n  },\n  \"schema\": \"heptakernel.native-linux-kstrtobool-v1-abi.v1\",\n  \"source\": \"src/linux_kstrtobool_v1.hepta\",\n  \"source_counts\": {\n    \"blocks\": 18,\n    \"functions\": 1,\n    \"instructions\": 65\n  },\n  \"source_identity\": {\n    \"bytes\": 4172,\n    \"git_blob\": \"27083aabf94fa35b1e6a37c56c4d716c1ad1d7ed\",\n    \"sha256\": \"dede57a061cdf4c350c0653606da81cc36dc40af3957dee323368099e38e4234\"\n  },\n  \"support_notes\": [\n    \"e/E,y/Y,t/T,1 are true and d/D,n/N,f/F,0 are false in this fixed version.\",\n    \"Only o/O selects the second-byte table: n/N true, f/F false.\",\n    \"All later bytes are ignored; of, offanything, yes! and enabled are examples of accepted prefixes.\",\n    \"Raw control bytes0x10/0x11 are invalid and must not alias the digit0/1 cases through case folding.\",\n    \"Empty capture and missing second byte for o/O are explicit typed-view refusals, not claims about dereferencing an invalid C pointer.\",\n    \"One-byte0/1 is an explicit value encoding; no host _Bool object representation is exposed.\"\n  ]\n}\n"
PUBLIC_SOURCE = "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(native_linux_kstrtobool_v1)\nfn native_linux_kstrtobool_v1(captured:readbuf,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)\nblock start(captured:readbuf,output:mutbuf)\n  output_size:usize = buffer.len(output)\n  output_exact:usize = const() {\"value\":1}\n  output_valid:bool = compare.eq(output_size,output_exact)\n  branch output_valid check_capture(captured,output) invalid()\nblock check_capture(cc_input:readbuf,cc_output:mutbuf)\n  cc_size:usize = buffer.len(cc_input)\n  cc_zero:usize = const() {\"value\":0}\n  cc_nonempty:bool = compare.gt(cc_size,cc_zero)\n  branch cc_nonempty first(cc_input,cc_output) invalid()\nblock first(fi_input:readbuf,fi_output:mutbuf)\n  fi_index:usize = const() {\"value\":0}\n  fi_byte:u8 = buffer.load(fi_input,fi_index)\n  fi_char:u64 = int.cast(fi_byte) {\"mode\":\"wrap\"}\n  fi_one:u64 = const() {\"value\":49}\n  fi_is_one:bool = compare.eq(fi_char,fi_one)\n  branch fi_is_one true_result(fi_output) digit_zero(fi_input,fi_output,fi_char)\nblock digit_zero(dz_input:readbuf,dz_output:mutbuf,dz_char:u64)\n  dz_zero:u64 = const() {\"value\":48}\n  dz_is_zero:bool = compare.eq(dz_char,dz_zero)\n  branch dz_is_zero false_result(dz_output) fold(dz_input,dz_output,dz_char)\nblock fold(fo_input:readbuf,fo_output:mutbuf,fo_char:u64)\n  fo_case_bit:u64 = const() {\"value\":32}\n  fo_lower:u64 = bit.or(fo_char,fo_case_bit)\n  fo_e:u64 = const() {\"value\":101}\n  fo_is_e:bool = compare.eq(fo_lower,fo_e)\n  branch fo_is_e true_result(fo_output) check_y(fo_input,fo_output,fo_lower)\nblock check_y(cy_input:readbuf,cy_output:mutbuf,cy_char:u64)\n  cy_y:u64 = const() {\"value\":121}\n  cy_is_y:bool = compare.eq(cy_char,cy_y)\n  branch cy_is_y true_result(cy_output) check_t(cy_input,cy_output,cy_char)\nblock check_t(ct_input:readbuf,ct_output:mutbuf,ct_char:u64)\n  ct_t:u64 = const() {\"value\":116}\n  ct_is_t:bool = compare.eq(ct_char,ct_t)\n  branch ct_is_t true_result(ct_output) check_d(ct_input,ct_output,ct_char)\nblock check_d(cd_input:readbuf,cd_output:mutbuf,cd_char:u64)\n  cd_d:u64 = const() {\"value\":100}\n  cd_is_d:bool = compare.eq(cd_char,cd_d)\n  branch cd_is_d false_result(cd_output) check_n(cd_input,cd_output,cd_char)\nblock check_n(cn_input:readbuf,cn_output:mutbuf,cn_char:u64)\n  cn_n:u64 = const() {\"value\":110}\n  cn_is_n:bool = compare.eq(cn_char,cn_n)\n  branch cn_is_n false_result(cn_output) check_f(cn_input,cn_output,cn_char)\nblock check_f(cf_input:readbuf,cf_output:mutbuf,cf_char:u64)\n  cf_f:u64 = const() {\"value\":102}\n  cf_is_f:bool = compare.eq(cf_char,cf_f)\n  branch cf_is_f false_result(cf_output) check_o(cf_input,cf_output,cf_char)\nblock check_o(co_input:readbuf,co_output:mutbuf,co_char:u64)\n  co_o:u64 = const() {\"value\":111}\n  co_is_o:bool = compare.eq(co_char,co_o)\n  branch co_is_o second_extent(co_input,co_output) invalid()\nblock second_extent(se_input:readbuf,se_output:mutbuf)\n  se_size:usize = buffer.len(se_input)\n  se_minimum:usize = const() {\"value\":2}\n  se_present:bool = compare.ge(se_size,se_minimum)\n  branch se_present second(se_input,se_output) invalid()\nblock second(sc_input:readbuf,sc_output:mutbuf)\n  sc_index:usize = const() {\"value\":1}\n  sc_byte:u8 = buffer.load(sc_input,sc_index)\n  sc_char:u64 = int.cast(sc_byte) {\"mode\":\"wrap\"}\n  sc_case_bit:u64 = const() {\"value\":32}\n  sc_lower:u64 = bit.or(sc_char,sc_case_bit)\n  sc_n:u64 = const() {\"value\":110}\n  sc_is_n:bool = compare.eq(sc_lower,sc_n)\n  branch sc_is_n true_result(sc_output) check_second_f(sc_output,sc_lower)\nblock check_second_f(sf_output:mutbuf,sf_char:u64)\n  sf_f:u64 = const() {\"value\":102}\n  sf_is_f:bool = compare.eq(sf_char,sf_f)\n  branch sf_is_f false_result(sf_output) invalid()\nblock true_result(tr_output:mutbuf)\n  tr_byte:u8 = const() {\"value\":1}\n  jump publish(tr_output,tr_byte)\nblock false_result(fr_output:mutbuf)\n  fr_byte:u8 = const() {\"value\":0}\n  jump publish(fr_output,fr_byte)\nblock publish(pu_output:mutbuf,pu_byte:u8)\n  pu_index:usize = const() {\"value\":0}\n  _ = buffer.store(pu_output,pu_index,pu_byte)\n  pu_success:u64 = const() {\"value\":0}\n  ret(pu_success)\nblock invalid()\n  invalid_errno:u64 = const() {\"value\":18446744073709551594}\n  ret(invalid_errno)\nend\n"

def require(condition, message):
    if not condition:
        raise ValueError(message)


def identity(data):
    require(type(data) is bytes, "raw complete bytes")
    return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()}


def read_pin(row):
    path = ROOT / row["path"]
    st = path.lstat()
    require(stat.S_ISREG(st.st_mode) and (st.st_mode & 0o777) == row["mode"],
            "regular pinned mode: " + row["path"])
    data = path.read_bytes()
    require(identity(data) == {key: row[key] for key in ("bytes", "sha256", "git_blob")},
            "complete pinned bytes: " + row["path"])
    return data


def source_paths():
    return tuple(ROOT / path for path in sorted(set(CORE_PATHS) | {r["path"] for r in PINS}))


def derive_source():
    return PUBLIC_SOURCE.encode("ascii")


def abi_contract():
    return json.loads(ABI_BYTES)


def lexical_counts(source):
    text = source.decode("ascii")
    require(text.endswith("\n") and "\n\n" not in text, "exact HIA line grammar")
    functions = {}
    active = None
    for line in text.splitlines():
        if line.startswith("fn "):
            require(active is None, "closed function")
            active = re.fullmatch(r"fn ([A-Za-z_][A-Za-z_0-9]*)\(.*", line).group(1)
            require(active not in functions, "unique function")
            functions[active] = set()
        elif line == "end":
            require(active is not None, "matched end")
            active = None
        elif line.startswith("block "):
            require(active is not None, "block belongs to function")
            fields = line[line.index("(") + 1:-1]
            names = [item.split(":")[0] for item in fields.split(",")] if fields else []
            require(len(names) == len(set(names)), "unique block names")
            require(functions[active].isdisjoint(names), "function-wide block SSA")
            functions[active].update(names)
        else:
            match = re.match(r"  ([A-Za-z_][A-Za-z_0-9]*):(?:u64|usize|u8|bool) = ", line)
            if match:
                require(active is not None and match.group(1) not in functions[active],
                        "function-wide instruction SSA")
                functions[active].add(match.group(1))
    require(active is None and tuple(functions) == (EXPORT,), "exact one-function scope")
    counts = {"functions": len(functions),
              "blocks": sum(line.startswith("block ") for line in text.splitlines()),
              "instructions": sum(line.startswith("  ") for line in text.splitlines())}
    require(counts == {"functions": 1, "blocks": 18, "instructions": 65},
            "complete source counts")
    return counts


def check():
    for row in PINS:
        read_pin(row)
    lock = (ROOT / LINUX_LOCK).read_bytes()
    require(lock == LINUX_LOCK_BYTES.encode("ascii"), "whole Linux lock")
    data = (ROOT / SOURCE).read_bytes()
    require(data == derive_source(), "exact generated HIA")
    counts = lexical_counts(data)
    contract = abi_contract()
    require(contract["source_identity"] == identity(data), "HIA identity in ABI")
    require(contract["source_counts"] == counts, "ABI source counts")
    require((ROOT / ABI).read_bytes() == ABI_BYTES.encode("ascii"), "exact generated ABI")
    compiler = json.loads(read_pin(next(r for r in PINS if r["path"].endswith("hia-link-disjoint-toolchain-lock.json"))))
    require(compiler["profile"] == contract["profile"] and not compiler["alloc_allowed_in_link_profile"],
            "original ordinary Disjoint profile")
    require(all(counts[key] <= compiler["link_payload_limits"][key]
                for key in ("functions", "blocks", "instructions")), "original payload limits")
    return {"status": "PASS", "source": identity(data), "counts": counts,
            "function_wide_ssa_unique": True, "pinned_data_files": len(PINS),
            "compiler_invocations": 0, "decoder_invocations": 0, "gate_calls": 0,
            "native_loads": 0, "native_calls": 0, "guest_executions": 0}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if args.write:
        for row in PINS:
            read_pin(row)
        require((ROOT / LINUX_LOCK).read_bytes() == LINUX_LOCK_BYTES.encode("ascii"),
                "locked selected Linux files")
        for relative, data in ((SOURCE, derive_source()), (ABI, ABI_BYTES.encode("ascii"))):
            path = ROOT / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            path.chmod(0o644)
    print(json.dumps(check(), sort_keys=True))


if __name__ == "__main__":
    main()
