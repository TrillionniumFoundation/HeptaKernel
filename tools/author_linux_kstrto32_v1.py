#!/usr/bin/env python3
"""Deterministic HIA/ABI author for bounded pinned-Linux kstrtouint/kstrtoint."""
import argparse
import hashlib
import json
import re
import stat
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = "src/linux_kstrto32_v1.hepta"
ABI = "compatibility/native-linux-kstrto32-v1-abi.json"
LINUX_LOCK = "compatibility/native-linux-kstrto32-v1-linux-source-lock.json"
EXPORTS = ("native_linux_kstrtouint_v1", "native_linux_kstrtoint_v1")
CORE_PATHS = (
    SOURCE, ABI, LINUX_LOCK, "tools/author_linux_kstrto32_v1.py",
    "tests/linux_kstrto32_v1_reference.py", "tests/linux_kstrto32_v1_cases.py",
    "tests/linux_kstrto32_v1_text.py", "tests/test_linux_kstrto32_v1.py",
    "docs/native-linux-kstrto32-v1.md",
)

PINS = json.loads(r'''[
  {
    "bytes": 14368,
    "git_blob": "bac1c057e1b0daade671176d252c0e4a1ae73c89",
    "mode": 420,
    "path": "tests/linux_reference/kstrto32_locked/lib/kstrtox.c",
    "sha256": "b2b52e31906d7a0e7231d5abf4713a13c91bf398ffa39fcc0ea937187cb606e8"
  },
  {
    "bytes": 833,
    "git_blob": "73dee79fd8ed2ad72aaae8b9c27ec55054fd2e2b",
    "mode": 420,
    "path": "tests/linux_reference/kstrto32_locked/lib/kstrtox.h",
    "sha256": "7af24f296c90d0fb561f5f8d5daa893e315042d16c21af71d79e0f03e3ee3a8c"
  },
  {
    "bytes": 22514,
    "git_blob": "9255234752db0314ee34d730788636e79792ddb1",
    "mode": 420,
    "path": "tests/linux_reference/kstrto32_locked/lib/test-kstrtox.c",
    "sha256": "44205c2f6425abd66efe8f05354e2f5d6c9515722a97b10436d930b007a1b8ab"
  },
  {
    "bytes": 1426,
    "git_blob": "c819fe269eb2b6b60f9b70acf966307b50d45dc0",
    "mode": 420,
    "path": "tests/linux_reference/kstrto32_locked/lib/ctype.c",
    "sha256": "1675d7654e76e66979b031d05570f73438f1f3808fca8c6f1d51274181ad2d59"
  },
  {
    "bytes": 6840,
    "git_blob": "b41b9736886ff043f13bceb676e829603f128548",
    "mode": 420,
    "path": "tests/linux_reference/kstrto32_locked/include/linux/kstrtox.h",
    "sha256": "5f3dec3121a7aa0d1ae3ad9b7001f502bb056a136e2f2e296c408fd6cabea171"
  },
  {
    "bytes": 1912,
    "git_blob": "bc95aef2219cf43437acca25f190bdf50ee54c4c",
    "mode": 420,
    "path": "tests/linux_reference/kstrto32_locked/include/linux/ctype.h",
    "sha256": "eb8af725f1e42866009e36ed110bc03d0b6e3eb522b475573e7226530f803d50"
  },
  {
    "bytes": 1021,
    "git_blob": "0562dc51435e2dc1930f74ea435abd853f755cd6",
    "mode": 420,
    "path": "tests/linux_reference/kstrto32_locked/include/linux/args.h",
    "sha256": "7b9a0b517d98542fedb701fe867d1902db041c3d7c50f95cffabbf04a253d1fd"
  },
  {
    "bytes": 7039,
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420,
    "path": "tests/linux_reference/kstrto32_locked/include/linux/types.h",
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6"
  },
  {
    "bytes": 20051,
    "git_blob": "a8cb6319b4fb7cffea42067464e4de817f8c3761",
    "mode": 420,
    "path": "tests/linux_reference/kstrto32_locked/include/linux/overflow.h",
    "sha256": "2fe83917dd2718dec8a52c5eb0bb20b4e4bf6e2b2588c9e1a4d36c8a7d97dd3d"
  },
  {
    "bytes": 1481,
    "git_blob": "8b0c754bab02562b28ac7e7a539c7652764cdbb7",
    "mode": 420,
    "path": "tests/linux_reference/kstrto32_locked/include/linux/errno.h",
    "sha256": "e49469284a3014e6cbca27f852a75e4e540818d38b33edff7eb2c4fe8dd268c6"
  },
  {
    "bytes": 2035,
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
    "mode": 420,
    "path": "tests/linux_reference/kstrto32_locked/include/uapi/linux/types.h",
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd"
  },
  {
    "bytes": 23,
    "git_blob": "70f2bd34e3354bc551ae6d0481f752c642ad6a40",
    "mode": 420,
    "path": "tests/linux_reference/kstrto32_locked/include/uapi/linux/errno.h",
    "sha256": "a47fb2f49bce0546a1e88805cec954338abb1b2ac87de042166e8e3a74b23261"
  },
  {
    "bytes": 248,
    "git_blob": "7ad4dd01b8bf06ea32de159e04ab96bf2396dec0",
    "mode": 420,
    "path": "tests/linux_reference/kstrto32_locked/include/uapi/asm-generic/types.h",
    "sha256": "e768a8355242ccf2c18e629ff7cebd9cbeda19e7f6823e16f163efa02ce29d35"
  },
  {
    "bytes": 879,
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
    "mode": 420,
    "path": "tests/linux_reference/kstrto32_locked/include/uapi/asm-generic/int-ll64.h",
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc"
  },
  {
    "bytes": 1612,
    "git_blob": "9653140bff92dd2ee5a261a66dfe6c5687c3e956",
    "mode": 420,
    "path": "tests/linux_reference/kstrto32_locked/include/uapi/asm-generic/errno-base.h",
    "sha256": "2c148e92b8318deeb767fabd60822113e575ee664ff09a1873aed8f7a495793c"
  },
  {
    "bytes": 5826,
    "git_blob": "bd78e69e0a43f190dffb9870e9cc68d5391f2b8d",
    "mode": 420,
    "path": "tests/linux_reference/kstrto32_locked/include/uapi/asm-generic/errno.h",
    "sha256": "66a5ad60566fdd62e41701bcfc42bfeca5e5696ad1d47d78981575e0c51622be"
  },
  {
    "bytes": 321,
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
    "mode": 420,
    "path": "tests/linux_reference/kstrto32_locked/arch/x86/include/uapi/asm/bitsperlong.h",
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43"
  },
  {
    "bytes": 1107,
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
    "mode": 420,
    "path": "tests/linux_reference/kstrto32_locked/include/uapi/asm-generic/bitsperlong.h",
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6"
  },
  {
    "bytes": 863,
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807",
    "mode": 420,
    "path": "tests/linux_reference/kstrto32_locked/include/asm-generic/int-ll64.h",
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a"
  },
  {
    "bytes": 4436,
    "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f",
    "mode": 420,
    "path": "compatibility/hia-link-disjoint-toolchain-lock.json",
    "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04"
  },
  {
    "bytes": 18279,
    "git_blob": "ded39232756db9f831060b54c5d5859d4e7cec0d",
    "mode": 420,
    "path": "tests/fixtures/linux_kstrto32_v1/typed-parent.py.txt",
    "sha256": "ddb45f13dc5e80c09ab6d3fc4dc5466079529ff3b24389faa418648c3778eb69"
  },
  {
    "bytes": 14965,
    "git_blob": "a87252559eed7a75df1cb85fc1a9c509abd03924",
    "mode": 420,
    "path": "tests/fixtures/linux_kstrto32_v1/unsigned-hia-parent.hepta.txt",
    "sha256": "7f530550a77915c3ee650f1bcb90d17386ec726aa3956e9d4c9cc40246454f88"
  },
  {
    "bytes": 16300,
    "git_blob": "11b607515db47e0d8a22a383c1922107e8e9b145",
    "mode": 420,
    "path": "tests/fixtures/linux_kstrto32_v1/signed-hia-parent.hepta.txt",
    "sha256": "b0446946b982b4eeb04975e2a3ea5c2bd347157e1b075314232b725090a37259"
  }
]''')
LINUX_LOCK_BYTES = "{\n  \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n  \"entries\": [\n    \"lib/kstrtox.c:kstrtouint\",\n    \"lib/kstrtox.c:kstrtoint\"\n  ],\n  \"equivalent_linux_aliases\": {\n    \"kstrtos32\": {\n      \"definition\": \"include/linux/kstrtox.h\",\n      \"delegates_to\": \"kstrtoint\",\n      \"type\": \"s32 is signed int in the fixed int-ll64 type chain\"\n    },\n    \"kstrtou32\": {\n      \"definition\": \"include/linux/kstrtox.h\",\n      \"delegates_to\": \"kstrtouint\",\n      \"type\": \"u32 is unsigned int in the fixed int-ll64 type chain\"\n    }\n  },\n  \"files\": [\n    {\n      \"bytes\": 14368,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"bac1c057e1b0daade671176d252c0e4a1ae73c89\",\n      \"local_path\": \"tests/linux_reference/kstrto32_locked/lib/kstrtox.c\",\n      \"mode\": 420,\n      \"repository\": \"gregkh/linux\",\n      \"sha256\": \"b2b52e31906d7a0e7231d5abf4713a13c91bf398ffa39fcc0ea937187cb606e8\",\n      \"upstream_path\": \"lib/kstrtox.c\"\n    },\n    {\n      \"bytes\": 833,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"73dee79fd8ed2ad72aaae8b9c27ec55054fd2e2b\",\n      \"local_path\": \"tests/linux_reference/kstrto32_locked/lib/kstrtox.h\",\n      \"mode\": 420,\n      \"repository\": \"gregkh/linux\",\n      \"sha256\": \"7af24f296c90d0fb561f5f8d5daa893e315042d16c21af71d79e0f03e3ee3a8c\",\n      \"upstream_path\": \"lib/kstrtox.h\"\n    },\n    {\n      \"bytes\": 22514,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"9255234752db0314ee34d730788636e79792ddb1\",\n      \"local_path\": \"tests/linux_reference/kstrto32_locked/lib/test-kstrtox.c\",\n      \"mode\": 420,\n      \"repository\": \"gregkh/linux\",\n      \"sha256\": \"44205c2f6425abd66efe8f05354e2f5d6c9515722a97b10436d930b007a1b8ab\",\n      \"upstream_path\": \"lib/test-kstrtox.c\"\n    },\n    {\n      \"bytes\": 1426,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"c819fe269eb2b6b60f9b70acf966307b50d45dc0\",\n      \"local_path\": \"tests/linux_reference/kstrto32_locked/lib/ctype.c\",\n      \"mode\": 420,\n      \"repository\": \"gregkh/linux\",\n      \"sha256\": \"1675d7654e76e66979b031d05570f73438f1f3808fca8c6f1d51274181ad2d59\",\n      \"upstream_path\": \"lib/ctype.c\"\n    },\n    {\n      \"bytes\": 6840,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"b41b9736886ff043f13bceb676e829603f128548\",\n      \"local_path\": \"tests/linux_reference/kstrto32_locked/include/linux/kstrtox.h\",\n      \"mode\": 420,\n      \"repository\": \"gregkh/linux\",\n      \"sha256\": \"5f3dec3121a7aa0d1ae3ad9b7001f502bb056a136e2f2e296c408fd6cabea171\",\n      \"upstream_path\": \"include/linux/kstrtox.h\"\n    },\n    {\n      \"bytes\": 1912,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"bc95aef2219cf43437acca25f190bdf50ee54c4c\",\n      \"local_path\": \"tests/linux_reference/kstrto32_locked/include/linux/ctype.h\",\n      \"mode\": 420,\n      \"repository\": \"gregkh/linux\",\n      \"sha256\": \"eb8af725f1e42866009e36ed110bc03d0b6e3eb522b475573e7226530f803d50\",\n      \"upstream_path\": \"include/linux/ctype.h\"\n    },\n    {\n      \"bytes\": 1021,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"0562dc51435e2dc1930f74ea435abd853f755cd6\",\n      \"local_path\": \"tests/linux_reference/kstrto32_locked/include/linux/args.h\",\n      \"mode\": 420,\n      \"repository\": \"gregkh/linux\",\n      \"sha256\": \"7b9a0b517d98542fedb701fe867d1902db041c3d7c50f95cffabbf04a253d1fd\",\n      \"upstream_path\": \"include/linux/args.h\"\n    },\n    {\n      \"bytes\": 7039,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"53e0adca4b9fb516e5b7bbcaadeced855fa567b2\",\n      \"local_path\": \"tests/linux_reference/kstrto32_locked/include/linux/types.h\",\n      \"mode\": 420,\n      \"repository\": \"gregkh/linux\",\n      \"sha256\": \"d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6\",\n      \"upstream_path\": \"include/linux/types.h\"\n    },\n    {\n      \"bytes\": 20051,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"a8cb6319b4fb7cffea42067464e4de817f8c3761\",\n      \"local_path\": \"tests/linux_reference/kstrto32_locked/include/linux/overflow.h\",\n      \"mode\": 420,\n      \"repository\": \"gregkh/linux\",\n      \"sha256\": \"2fe83917dd2718dec8a52c5eb0bb20b4e4bf6e2b2588c9e1a4d36c8a7d97dd3d\",\n      \"upstream_path\": \"include/linux/overflow.h\"\n    },\n    {\n      \"bytes\": 1481,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"8b0c754bab02562b28ac7e7a539c7652764cdbb7\",\n      \"local_path\": \"tests/linux_reference/kstrto32_locked/include/linux/errno.h\",\n      \"mode\": 420,\n      \"repository\": \"gregkh/linux\",\n      \"sha256\": \"e49469284a3014e6cbca27f852a75e4e540818d38b33edff7eb2c4fe8dd268c6\",\n      \"upstream_path\": \"include/linux/errno.h\"\n    },\n    {\n      \"bytes\": 2035,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"48b933938877d95d6c2a412ed2d7b2e62ace2797\",\n      \"local_path\": \"tests/linux_reference/kstrto32_locked/include/uapi/linux/types.h\",\n      \"mode\": 420,\n      \"repository\": \"gregkh/linux\",\n      \"sha256\": \"f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd\",\n      \"upstream_path\": \"include/uapi/linux/types.h\"\n    },\n    {\n      \"bytes\": 23,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"70f2bd34e3354bc551ae6d0481f752c642ad6a40\",\n      \"local_path\": \"tests/linux_reference/kstrto32_locked/include/uapi/linux/errno.h\",\n      \"mode\": 420,\n      \"repository\": \"gregkh/linux\",\n      \"sha256\": \"a47fb2f49bce0546a1e88805cec954338abb1b2ac87de042166e8e3a74b23261\",\n      \"upstream_path\": \"include/uapi/linux/errno.h\"\n    },\n    {\n      \"bytes\": 248,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"7ad4dd01b8bf06ea32de159e04ab96bf2396dec0\",\n      \"local_path\": \"tests/linux_reference/kstrto32_locked/include/uapi/asm-generic/types.h\",\n      \"mode\": 420,\n      \"repository\": \"gregkh/linux\",\n      \"sha256\": \"e768a8355242ccf2c18e629ff7cebd9cbeda19e7f6823e16f163efa02ce29d35\",\n      \"upstream_path\": \"include/uapi/asm-generic/types.h\"\n    },\n    {\n      \"bytes\": 879,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"1ed06964257c384b9a8cb0df90a650d043f8f232\",\n      \"local_path\": \"tests/linux_reference/kstrto32_locked/include/uapi/asm-generic/int-ll64.h\",\n      \"mode\": 420,\n      \"repository\": \"gregkh/linux\",\n      \"sha256\": \"faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc\",\n      \"upstream_path\": \"include/uapi/asm-generic/int-ll64.h\"\n    },\n    {\n      \"bytes\": 1612,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"9653140bff92dd2ee5a261a66dfe6c5687c3e956\",\n      \"local_path\": \"tests/linux_reference/kstrto32_locked/include/uapi/asm-generic/errno-base.h\",\n      \"mode\": 420,\n      \"repository\": \"gregkh/linux\",\n      \"sha256\": \"2c148e92b8318deeb767fabd60822113e575ee664ff09a1873aed8f7a495793c\",\n      \"upstream_path\": \"include/uapi/asm-generic/errno-base.h\"\n    },\n    {\n      \"bytes\": 5826,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"bd78e69e0a43f190dffb9870e9cc68d5391f2b8d\",\n      \"local_path\": \"tests/linux_reference/kstrto32_locked/include/uapi/asm-generic/errno.h\",\n      \"mode\": 420,\n      \"repository\": \"gregkh/linux\",\n      \"sha256\": \"66a5ad60566fdd62e41701bcfc42bfeca5e5696ad1d47d78981575e0c51622be\",\n      \"upstream_path\": \"include/uapi/asm-generic/errno.h\"\n    },\n    {\n      \"bytes\": 321,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"5d72c84588388793d0d54a21b8252c48af3347d6\",\n      \"local_path\": \"tests/linux_reference/kstrto32_locked/arch/x86/include/uapi/asm/bitsperlong.h\",\n      \"mode\": 420,\n      \"repository\": \"gregkh/linux\",\n      \"sha256\": \"8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43\",\n      \"upstream_path\": \"arch/x86/include/uapi/asm/bitsperlong.h\"\n    },\n    {\n      \"bytes\": 1107,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"fadb3f857f2855db40dca88333d977e6a51b4c11\",\n      \"local_path\": \"tests/linux_reference/kstrto32_locked/include/uapi/asm-generic/bitsperlong.h\",\n      \"mode\": 420,\n      \"repository\": \"gregkh/linux\",\n      \"sha256\": \"fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6\",\n      \"upstream_path\": \"include/uapi/asm-generic/bitsperlong.h\"\n    },\n    {\n      \"bytes\": 863,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"a248545f1e18ca3919a3971fa2df23ec09194807\",\n      \"local_path\": \"tests/linux_reference/kstrto32_locked/include/asm-generic/int-ll64.h\",\n      \"mode\": 420,\n      \"repository\": \"gregkh/linux\",\n      \"sha256\": \"6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a\",\n      \"upstream_path\": \"include/asm-generic/int-ll64.h\"\n    }\n  ],\n  \"linux\": {\n    \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n    \"repository\": \"gregkh/linux\",\n    \"version\": \"7.3.4\"\n  },\n  \"private_dependencies\": [\n    \"kstrtoull\",\n    \"kstrtoll\",\n    \"_kstrtoull\",\n    \"_parse_integer_fixup_radix\",\n    \"_parse_integer_limit\",\n    \"_parse_integer default max_chars INT_MAX and init 0\",\n    \"_tolower and isxdigit\"\n  ],\n  \"profile\": {\n    \"byte_bits\": 8,\n    \"host_abi\": \"x86-64 LP64\",\n    \"output\": \"Exact four-byte little-endian unsigned32 or signed32 two's-complement bits.\",\n    \"reference_bound\": \"Linux requires NUL-terminated input; this wrapper accepts a 1..4096-byte captured view containing its first NUL.\",\n    \"scalar_base\": \"low32 of raw u64\",\n    \"signed_error_order\": \"unsigned64 overflow first, then zero-digit and complete trailing syntax, then signed64 range, then int32 range, then four result stores\",\n    \"signed_int_bits\": 32,\n    \"signed_long_long_bits\": 64,\n    \"supported_bases\": \"Normalized bases 0..16 including the pinned base-1 zero-string behavior; bases above16 are outside this wrapper contract.\",\n    \"type_alias_evidence\": \"include/asm-generic/int-ll64.h binds s32/u32 to __s32/__u32; the full UAPI int-ll64 header binds those to signed/unsigned int.\",\n    \"unsigned_error_order\": \"unsigned64 overflow first, then zero-digit and complete trailing syntax, then uint32 range, then four result stores\",\n    \"unsigned_int_bits\": 32,\n    \"unsigned_long_long_bits\": 64\n  },\n  \"schema\": \"heptakernel.linux-kstrto32-v1-source-lock.v1\",\n  \"scope\": \"Complete selected upstream semantic/type/errno/test source files, not a preprocessed whole-kernel include closure. Two 32-bit parser entries only; no other integer-width or from_user conversion.\"\n}\n"
ABI_BYTES = "{\n  \"admission_order\": [\n    \"output length exactly 4\",\n    \"captured length 1..4096\",\n    \"normalized base 0..16\",\n    \"first NUL present inside captured view\",\n    \"entry-specific one-sign grammar and Linux radix fixup\",\n    \"checked unsigned64 multiply/add with saturating private accumulator and sticky overflow\",\n    \"unsigned ERANGE before zero-digit and trailing-character checks\",\n    \"optional one newline immediately before NUL\",\n    \"signed entry retains the original signed64 magnitude check\",\n    \"uint32 or int32 range only after the original64 conversion succeeds\",\n    \"signed magnitude converted to raw-u64 bits when negative\",\n    \"four output byte stores\"\n  ],\n  \"commit\": \"Admission before four ordered byte stores; no hardware-atomic publication claim.\",\n  \"default_runtime_integrated\": false,\n  \"export_count\": 2,\n  \"exports\": [\n    {\n      \"effect_mask\": 14,\n      \"effects\": [\n        \"read\",\n        \"write\",\n        \"trap\"\n      ],\n      \"metadata_contract\": 1,\n      \"name\": \"native_linux_kstrtouint_v1\",\n      \"parameter_codes\": [\n        6,\n        1,\n        7\n      ],\n      \"parameters\": [\n        \"captured:readbuf\",\n        \"raw_base:u64\",\n        \"output:mutbuf\"\n      ],\n      \"result\": \"u64\",\n      \"result_code\": 1,\n      \"scalar_register_words\": 5\n    },\n    {\n      \"effect_mask\": 14,\n      \"effects\": [\n        \"read\",\n        \"write\",\n        \"trap\"\n      ],\n      \"metadata_contract\": 1,\n      \"name\": \"native_linux_kstrtoint_v1\",\n      \"parameter_codes\": [\n        6,\n        1,\n        7\n      ],\n      \"parameters\": [\n        \"captured:readbuf\",\n        \"raw_base:u64\",\n        \"output:mutbuf\"\n      ],\n      \"result\": \"u64\",\n      \"result_code\": 1,\n      \"scalar_register_words\": 5\n    }\n  ],\n  \"failure_preserves_entire_output_root\": true,\n  \"full_linux_acceptance\": \"HOLD\",\n  \"import_count\": 0,\n  \"imports\": [],\n  \"input_domain\": \"Stable disjoint resident input/output byte views and one raw unsigned64 base carrier; base normalizes to unsigned32.\",\n  \"input_is_readonly\": true,\n  \"linux_reference\": {\n    \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n    \"lock\": \"compatibility/native-linux-kstrto32-v1-linux-source-lock.json\"\n  },\n  \"linux_source_lock\": \"compatibility/native-linux-kstrto32-v1-linux-source-lock.json\",\n  \"metadata_contract\": 1,\n  \"output\": {\n    \"byte_order\": \"little\",\n    \"bytes\": 4,\n    \"failure_errno\": {\n      \"invalid\": -22,\n      \"range\": -34\n    },\n    \"failure_return_u64\": {\n      \"invalid\": \"18446744073709551594\",\n      \"range\": \"18446744073709551582\"\n    },\n    \"layout\": [\n      {\n        \"bytes\": 4,\n        \"name\": \"unsigned_int_or_signed_int_twos_complement_bits\",\n        \"offset\": 0\n      }\n    ],\n    \"ranges\": {\n      \"native_linux_kstrtoint_v1\": {\n        \"maximum\": \"2147483647\",\n        \"minimum\": \"-2147483648\"\n      },\n      \"native_linux_kstrtouint_v1\": {\n        \"maximum\": \"4294967295\",\n        \"minimum\": \"0\"\n      }\n    },\n    \"success_status\": 0\n  },\n  \"preconditions\": [\n    \"The complete input is resident and stable for the call.\",\n    \"The complete output view is resident, exclusively mutable and disjoint from the input.\",\n    \"No live user pointer, concurrent mutation, physical memory fault or retained view is modeled.\"\n  ],\n  \"profile\": \"hepta.hia.program.disjoint.v1\",\n  \"qualification\": {\n    \"new_guest_boots\": 0,\n    \"new_hia_compilations\": 0,\n    \"new_library_loads\": 0,\n    \"new_native_calls\": 0,\n    \"stage\": \"unexecuted_source_candidate\"\n  },\n  \"schema\": \"heptakernel.native-linux-kstrto32-v1-abi.v1\",\n  \"source\": \"src/linux_kstrto32_v1.hepta\",\n  \"source_counts\": {\n    \"blocks\": 90,\n    \"functions\": 7,\n    \"instructions\": 378\n  },\n  \"source_identity\": {\n    \"bytes\": 27284,\n    \"git_blob\": \"5db1ee6459db9410976cb4618c34b3b6708d240f\",\n    \"sha256\": \"7e05b6c07a0316929cd1c532125765bf76bf07378bc7c237001899567db3ea0e\"\n  },\n  \"support_notes\": [\n    \"The pinned header's kstrtou32 and kstrtos32 delegate exactly to kstrtouint and kstrtoint; these aliases have the same specified behavior without extra HIA exports.\",\n    \"Normalized base1 accepts nonempty all-zero sequences with one optional plus; only the signed entry also accepts one leading minus.\",\n    \"Normalized bases above16 are outside this supported Linux contract and are rejected before input loads.\",\n    \"First-NUL suffix bytes remain in the complete input root and are not loaded.\",\n    \"A preliminary bounded NUL scan is wrapper admission, not an assertion about Linux C memory-access order.\",\n    \"The original INT_MAX character bound is not reached within a4096-byte capture.\",\n    \"Unsigned entry rejects minus, including negative zero, before any digit conversion. Signed -+ and -- are rejected.\",\n    \"Range narrowing does not precede syntax:4294967296! is EINVAL for either entry;18446744073709551616! is ERANGE.\",\n    \"Signed64 bound checks are retained before int32 narrowing. Signed zero and negative zero publish four zero bytes.\"\n  ]\n}\n"
PUBLIC_SOURCE = "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(native_linux_kstrtouint_v1,native_linux_kstrtoint_v1)\nfn native_linux_kstrtouint_v1(captured:readbuf,raw_base:u64,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)\nblock start(captured:readbuf,raw_base:u64,output:mutbuf)\n  output_size:usize = buffer.len(output)\n  output_exact:usize = const() {\"value\":4}\n  output_valid:bool = compare.eq(output_size,output_exact)\n  branch output_valid check_capture(captured,raw_base,output) invalid()\nblock check_capture(cc_input:readbuf,cc_raw_base:u64,cc_output:mutbuf)\n  cc_size:usize = buffer.len(cc_input)\n  cc_empty_size:usize = const() {\"value\":0}\n  cc_nonempty:bool = compare.gt(cc_size,cc_empty_size)\n  branch cc_nonempty check_extent(cc_input,cc_raw_base,cc_output,cc_size) invalid()\nblock check_extent(ce_input:readbuf,ce_raw_base:u64,ce_output:mutbuf,ce_size:usize)\n  ce_maximum:usize = const() {\"value\":4096}\n  ce_bounded:bool = compare.le(ce_size,ce_maximum)\n  branch ce_bounded check_base(ce_input,ce_raw_base,ce_output) invalid()\nblock check_base(cb_input:readbuf,cb_raw_base:u64,cb_output:mutbuf)\n  cb_mask:u64 = const() {\"value\":4294967295}\n  cb_base:u64 = bit.and(cb_raw_base,cb_mask)\n  cb_maximum:u64 = const() {\"value\":16}\n  cb_valid:bool = compare.le(cb_base,cb_maximum)\n  branch cb_valid find_end(cb_input,cb_base,cb_output) invalid()\nblock find_end(fe_input:readbuf,fe_base:u64,fe_output:mutbuf)\n  fe_end:u64 = call(fe_input) {\"function\":\"kstrto32_v1_nul\"}\n  fe_missing:u64 = const() {\"value\":18446744073709551615}\n  fe_found:bool = compare.ne(fe_end,fe_missing)\n  branch fe_found prepare(fe_input,fe_base,fe_output,fe_end) invalid()\nblock prepare(pr_input:readbuf,pr_base:u64,pr_output:mutbuf,pr_end:u64)\n  pr_token:u64 = call(pr_input,pr_end,pr_base) {\"function\":\"kstrto32_v1_unsigned_radix\"}\n  pr_mask:u64 = const() {\"value\":255}\n  pr_radix:u64 = bit.and(pr_token,pr_mask)\n  pr_shift:u64 = const() {\"value\":8}\n  pr_first:u64 = int.shr.checked(pr_token,pr_shift)\n  pr_zero:u64 = const() {\"value\":0}\n  jump digit_loop(pr_input,pr_output,pr_end,pr_radix,pr_first,pr_first,pr_zero,pr_zero)\nblock digit_loop(dl_input:readbuf,dl_output:mutbuf,dl_end:u64,dl_radix:u64,dl_first:u64,dl_index:u64,dl_value:u64,dl_overflow:u64)\n  dl_char:u64 = call(dl_input,dl_end,dl_index) {\"function\":\"kstrto32_v1_at\"}\n  dl_digit:u64 = call(dl_char) {\"function\":\"kstrto32_v1_digit\"}\n  dl_valid:bool = compare.lt(dl_digit,dl_radix)\n  branch dl_valid sticky_check(dl_input,dl_output,dl_end,dl_radix,dl_first,dl_index,dl_value,dl_overflow,dl_digit) finish(dl_input,dl_output,dl_end,dl_first,dl_index,dl_value,dl_overflow,dl_char)\nblock sticky_check(sc_input:readbuf,sc_output:mutbuf,sc_end:u64,sc_radix:u64,sc_first:u64,sc_index:u64,sc_value:u64,sc_overflow:u64,sc_digit:u64)\n  sc_zero:u64 = const() {\"value\":0}\n  sc_sticky:bool = compare.ne(sc_overflow,sc_zero)\n  branch sc_sticky saturate(sc_input,sc_output,sc_end,sc_radix,sc_first,sc_index) multiply(sc_input,sc_output,sc_end,sc_radix,sc_first,sc_index,sc_value,sc_digit)\nblock multiply(mu_input:readbuf,mu_output:mutbuf,mu_end:u64,mu_radix:u64,mu_first:u64,mu_index:u64,mu_value:u64,mu_digit:u64)\n  mu_mask:u64 = const() {\"value\":4294967295}\n  mu_shift:u64 = const() {\"value\":32}\n  mu_low:u64 = bit.and(mu_value,mu_mask)\n  mu_high:u64 = int.shr.checked(mu_value,mu_shift)\n  mu_low_product:u64 = int.mul.wrap(mu_low,mu_radix)\n  mu_high_product:u64 = int.mul.wrap(mu_high,mu_radix)\n  mu_carry:u64 = int.shr.checked(mu_low_product,mu_shift)\n  mu_combined_high:u64 = int.add.wrap(mu_high_product,mu_carry)\n  mu_overflow:bool = compare.gt(mu_combined_high,mu_mask)\n  branch mu_overflow saturate(mu_input,mu_output,mu_end,mu_radix,mu_first,mu_index) add_digit(mu_input,mu_output,mu_end,mu_radix,mu_first,mu_index,mu_value,mu_digit)\nblock add_digit(ad_input:readbuf,ad_output:mutbuf,ad_end:u64,ad_radix:u64,ad_first:u64,ad_index:u64,ad_value:u64,ad_digit:u64)\n  ad_product:u64 = int.mul.wrap(ad_value,ad_radix)\n  ad_sum:u64 = int.add.wrap(ad_product,ad_digit)\n  ad_overflow:bool = compare.lt(ad_sum,ad_product)\n  branch ad_overflow saturate(ad_input,ad_output,ad_end,ad_radix,ad_first,ad_index) accept_digit(ad_input,ad_output,ad_end,ad_radix,ad_first,ad_index,ad_sum)\nblock accept_digit(ac_input:readbuf,ac_output:mutbuf,ac_end:u64,ac_radix:u64,ac_first:u64,ac_index:u64,ac_value:u64)\n  ac_one:u64 = const() {\"value\":1}\n  ac_next:u64 = int.add.wrap(ac_index,ac_one)\n  ac_clear:u64 = const() {\"value\":0}\n  jump digit_loop(ac_input,ac_output,ac_end,ac_radix,ac_first,ac_next,ac_value,ac_clear)\nblock saturate(sa_input:readbuf,sa_output:mutbuf,sa_end:u64,sa_radix:u64,sa_first:u64,sa_index:u64)\n  sa_one:u64 = const() {\"value\":1}\n  sa_next:u64 = int.add.wrap(sa_index,sa_one)\n  sa_maximum:u64 = const() {\"value\":18446744073709551615}\n  jump digit_loop(sa_input,sa_output,sa_end,sa_radix,sa_first,sa_next,sa_maximum,sa_one)\nblock finish(fi_input:readbuf,fi_output:mutbuf,fi_end:u64,fi_first:u64,fi_index:u64,fi_value:u64,fi_overflow:u64,fi_char:u64)\n  fi_zero:u64 = const() {\"value\":0}\n  fi_range:bool = compare.ne(fi_overflow,fi_zero)\n  branch fi_range range_error() check_digits(fi_input,fi_output,fi_end,fi_first,fi_index,fi_value,fi_char)\nblock check_digits(cd_input:readbuf,cd_output:mutbuf,cd_end:u64,cd_first:u64,cd_index:u64,cd_value:u64,cd_char:u64)\n  cd_consumed:bool = compare.ne(cd_index,cd_first)\n  branch cd_consumed check_newline(cd_input,cd_output,cd_end,cd_index,cd_value,cd_char) invalid()\nblock check_newline(cn_input:readbuf,cn_output:mutbuf,cn_end:u64,cn_index:u64,cn_value:u64,cn_char:u64)\n  cn_newline:u64 = const() {\"value\":10}\n  cn_match:bool = compare.eq(cn_char,cn_newline)\n  branch cn_match skip_newline(cn_input,cn_output,cn_end,cn_index,cn_value) check_tail(cn_output,cn_value,cn_char)\nblock skip_newline(sn_input:readbuf,sn_output:mutbuf,sn_end:u64,sn_index:u64,sn_value:u64)\n  sn_one:u64 = const() {\"value\":1}\n  sn_after:u64 = int.add.wrap(sn_index,sn_one)\n  sn_char:u64 = call(sn_input,sn_end,sn_after) {\"function\":\"kstrto32_v1_at\"}\n  jump check_tail(sn_output,sn_value,sn_char)\nblock check_tail(ct_output:mutbuf,ct_value:u64,ct_char:u64)\n  ct_zero:u64 = const() {\"value\":0}\n  ct_valid:bool = compare.eq(ct_char,ct_zero)\n  branch ct_valid uint32_range(ct_output,ct_value) invalid()\nblock uint32_range(u32_output:mutbuf,u32_value:u64)\n  u32_limit:u64 = const() {\"value\":4294967295}\n  u32_valid:bool = compare.le(u32_value,u32_limit)\n  branch u32_valid publish(u32_output,u32_value) range_error()\nblock publish(pu_output:mutbuf,pu_value:u64)\n  pu_address_0:usize = const() {\"value\":0}\n  pu_shift_0:u64 = const() {\"value\":0}\n  pu_shifted_0:u64 = int.shr.checked(pu_value,pu_shift_0)\n  pu_octet_0:u8 = int.cast(pu_shifted_0) {\"mode\":\"wrap\"}\n  _ = buffer.store(pu_output,pu_address_0,pu_octet_0)\n  pu_address_1:usize = const() {\"value\":1}\n  pu_shift_1:u64 = const() {\"value\":8}\n  pu_shifted_1:u64 = int.shr.checked(pu_value,pu_shift_1)\n  pu_octet_1:u8 = int.cast(pu_shifted_1) {\"mode\":\"wrap\"}\n  _ = buffer.store(pu_output,pu_address_1,pu_octet_1)\n  pu_address_2:usize = const() {\"value\":2}\n  pu_shift_2:u64 = const() {\"value\":16}\n  pu_shifted_2:u64 = int.shr.checked(pu_value,pu_shift_2)\n  pu_octet_2:u8 = int.cast(pu_shifted_2) {\"mode\":\"wrap\"}\n  _ = buffer.store(pu_output,pu_address_2,pu_octet_2)\n  pu_address_3:usize = const() {\"value\":3}\n  pu_shift_3:u64 = const() {\"value\":24}\n  pu_shifted_3:u64 = int.shr.checked(pu_value,pu_shift_3)\n  pu_octet_3:u8 = int.cast(pu_shifted_3) {\"mode\":\"wrap\"}\n  _ = buffer.store(pu_output,pu_address_3,pu_octet_3)\n  pu_success:u64 = const() {\"value\":0}\n  ret(pu_success)\nblock invalid()\n  invalid_errno:u64 = const() {\"value\":18446744073709551594}\n  ret(invalid_errno)\nblock range_error()\n  range_errno:u64 = const() {\"value\":18446744073709551582}\n  ret(range_errno)\nend\nfn native_linux_kstrtoint_v1(captured:readbuf,raw_base:u64,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)\nblock start(captured:readbuf,raw_base:u64,output:mutbuf)\n  output_size:usize = buffer.len(output)\n  output_exact:usize = const() {\"value\":4}\n  output_valid:bool = compare.eq(output_size,output_exact)\n  branch output_valid check_capture(captured,raw_base,output) invalid()\nblock check_capture(cc_input:readbuf,cc_raw_base:u64,cc_output:mutbuf)\n  cc_size:usize = buffer.len(cc_input)\n  cc_empty_size:usize = const() {\"value\":0}\n  cc_nonempty:bool = compare.gt(cc_size,cc_empty_size)\n  branch cc_nonempty check_extent(cc_input,cc_raw_base,cc_output,cc_size) invalid()\nblock check_extent(ce_input:readbuf,ce_raw_base:u64,ce_output:mutbuf,ce_size:usize)\n  ce_maximum:usize = const() {\"value\":4096}\n  ce_bounded:bool = compare.le(ce_size,ce_maximum)\n  branch ce_bounded check_base(ce_input,ce_raw_base,ce_output) invalid()\nblock check_base(cb_input:readbuf,cb_raw_base:u64,cb_output:mutbuf)\n  cb_mask:u64 = const() {\"value\":4294967295}\n  cb_base:u64 = bit.and(cb_raw_base,cb_mask)\n  cb_maximum:u64 = const() {\"value\":16}\n  cb_valid:bool = compare.le(cb_base,cb_maximum)\n  branch cb_valid find_end(cb_input,cb_base,cb_output) invalid()\nblock find_end(fe_input:readbuf,fe_base:u64,fe_output:mutbuf)\n  fe_end:u64 = call(fe_input) {\"function\":\"kstrto32_v1_nul\"}\n  fe_missing:u64 = const() {\"value\":18446744073709551615}\n  fe_found:bool = compare.ne(fe_end,fe_missing)\n  branch fe_found prepare(fe_input,fe_base,fe_output,fe_end) invalid()\nblock prepare(pr_input:readbuf,pr_base:u64,pr_output:mutbuf,pr_end:u64)\n  pr_token:u64 = call(pr_input,pr_end,pr_base) {\"function\":\"kstrto32_v1_signed_radix\"}\n  pr_mask:u64 = const() {\"value\":255}\n  pr_radix:u64 = bit.and(pr_token,pr_mask)\n  pr_shift:u64 = const() {\"value\":8}\n  pr_first:u64 = int.shr.checked(pr_token,pr_shift)\n  pr_zero:u64 = const() {\"value\":0}\n  jump digit_loop(pr_input,pr_output,pr_end,pr_radix,pr_first,pr_first,pr_zero,pr_zero)\nblock digit_loop(dl_input:readbuf,dl_output:mutbuf,dl_end:u64,dl_radix:u64,dl_first:u64,dl_index:u64,dl_value:u64,dl_overflow:u64)\n  dl_char:u64 = call(dl_input,dl_end,dl_index) {\"function\":\"kstrto32_v1_at\"}\n  dl_digit:u64 = call(dl_char) {\"function\":\"kstrto32_v1_digit\"}\n  dl_valid:bool = compare.lt(dl_digit,dl_radix)\n  branch dl_valid sticky_check(dl_input,dl_output,dl_end,dl_radix,dl_first,dl_index,dl_value,dl_overflow,dl_digit) finish(dl_input,dl_output,dl_end,dl_first,dl_index,dl_value,dl_overflow,dl_char)\nblock sticky_check(sc_input:readbuf,sc_output:mutbuf,sc_end:u64,sc_radix:u64,sc_first:u64,sc_index:u64,sc_value:u64,sc_overflow:u64,sc_digit:u64)\n  sc_zero:u64 = const() {\"value\":0}\n  sc_sticky:bool = compare.ne(sc_overflow,sc_zero)\n  branch sc_sticky saturate(sc_input,sc_output,sc_end,sc_radix,sc_first,sc_index) multiply(sc_input,sc_output,sc_end,sc_radix,sc_first,sc_index,sc_value,sc_digit)\nblock multiply(mu_input:readbuf,mu_output:mutbuf,mu_end:u64,mu_radix:u64,mu_first:u64,mu_index:u64,mu_value:u64,mu_digit:u64)\n  mu_mask:u64 = const() {\"value\":4294967295}\n  mu_shift:u64 = const() {\"value\":32}\n  mu_low:u64 = bit.and(mu_value,mu_mask)\n  mu_high:u64 = int.shr.checked(mu_value,mu_shift)\n  mu_low_product:u64 = int.mul.wrap(mu_low,mu_radix)\n  mu_high_product:u64 = int.mul.wrap(mu_high,mu_radix)\n  mu_carry:u64 = int.shr.checked(mu_low_product,mu_shift)\n  mu_combined_high:u64 = int.add.wrap(mu_high_product,mu_carry)\n  mu_overflow:bool = compare.gt(mu_combined_high,mu_mask)\n  branch mu_overflow saturate(mu_input,mu_output,mu_end,mu_radix,mu_first,mu_index) add_digit(mu_input,mu_output,mu_end,mu_radix,mu_first,mu_index,mu_value,mu_digit)\nblock add_digit(ad_input:readbuf,ad_output:mutbuf,ad_end:u64,ad_radix:u64,ad_first:u64,ad_index:u64,ad_value:u64,ad_digit:u64)\n  ad_product:u64 = int.mul.wrap(ad_value,ad_radix)\n  ad_sum:u64 = int.add.wrap(ad_product,ad_digit)\n  ad_overflow:bool = compare.lt(ad_sum,ad_product)\n  branch ad_overflow saturate(ad_input,ad_output,ad_end,ad_radix,ad_first,ad_index) accept_digit(ad_input,ad_output,ad_end,ad_radix,ad_first,ad_index,ad_sum)\nblock accept_digit(ac_input:readbuf,ac_output:mutbuf,ac_end:u64,ac_radix:u64,ac_first:u64,ac_index:u64,ac_value:u64)\n  ac_one:u64 = const() {\"value\":1}\n  ac_next:u64 = int.add.wrap(ac_index,ac_one)\n  ac_clear:u64 = const() {\"value\":0}\n  jump digit_loop(ac_input,ac_output,ac_end,ac_radix,ac_first,ac_next,ac_value,ac_clear)\nblock saturate(sa_input:readbuf,sa_output:mutbuf,sa_end:u64,sa_radix:u64,sa_first:u64,sa_index:u64)\n  sa_one:u64 = const() {\"value\":1}\n  sa_next:u64 = int.add.wrap(sa_index,sa_one)\n  sa_maximum:u64 = const() {\"value\":18446744073709551615}\n  jump digit_loop(sa_input,sa_output,sa_end,sa_radix,sa_first,sa_next,sa_maximum,sa_one)\nblock finish(fi_input:readbuf,fi_output:mutbuf,fi_end:u64,fi_first:u64,fi_index:u64,fi_value:u64,fi_overflow:u64,fi_char:u64)\n  fi_zero:u64 = const() {\"value\":0}\n  fi_range:bool = compare.ne(fi_overflow,fi_zero)\n  branch fi_range range_error() check_digits(fi_input,fi_output,fi_end,fi_first,fi_index,fi_value,fi_char)\nblock check_digits(cd_input:readbuf,cd_output:mutbuf,cd_end:u64,cd_first:u64,cd_index:u64,cd_value:u64,cd_char:u64)\n  cd_consumed:bool = compare.ne(cd_index,cd_first)\n  branch cd_consumed check_newline(cd_input,cd_output,cd_end,cd_index,cd_value,cd_char) invalid()\nblock check_newline(cn_input:readbuf,cn_output:mutbuf,cn_end:u64,cn_index:u64,cn_value:u64,cn_char:u64)\n  cn_newline:u64 = const() {\"value\":10}\n  cn_match:bool = compare.eq(cn_char,cn_newline)\n  branch cn_match skip_newline(cn_input,cn_output,cn_end,cn_index,cn_value) check_tail(cn_input,cn_output,cn_value,cn_char)\nblock skip_newline(sn_input:readbuf,sn_output:mutbuf,sn_end:u64,sn_index:u64,sn_value:u64)\n  sn_one:u64 = const() {\"value\":1}\n  sn_after:u64 = int.add.wrap(sn_index,sn_one)\n  sn_char:u64 = call(sn_input,sn_end,sn_after) {\"function\":\"kstrto32_v1_at\"}\n  jump check_tail(sn_input,sn_output,sn_value,sn_char)\nblock check_tail(ct_input:readbuf,ct_output:mutbuf,ct_value:u64,ct_char:u64)\n  ct_zero:u64 = const() {\"value\":0}\n  ct_valid:bool = compare.eq(ct_char,ct_zero)\n  branch ct_valid check_sign(ct_input,ct_output,ct_value) invalid()\nblock check_sign(sg_input:readbuf,sg_output:mutbuf,sg_value:u64)\n  sg_address:usize = const() {\"value\":0}\n  sg_octet:u8 = buffer.load(sg_input,sg_address)\n  sg_character:u64 = int.cast(sg_octet) {\"mode\":\"wrap\"}\n  sg_minus:u64 = const() {\"value\":45}\n  sg_negative:bool = compare.eq(sg_character,sg_minus)\n  branch sg_negative negative_check(sg_output,sg_value) positive_check(sg_output,sg_value)\nblock negative_check(ng_output:mutbuf,ng_value:u64)\n  ng_limit:u64 = const() {\"value\":9223372036854775808}\n  ng_valid:bool = compare.le(ng_value,ng_limit)\n  branch ng_valid negative_int32(ng_output,ng_value) range_error()\nblock negative_int32(i32n_output:mutbuf,i32n_value:u64)\n  i32n_limit:u64 = const() {\"value\":2147483648}\n  i32n_valid:bool = compare.le(i32n_value,i32n_limit)\n  branch i32n_valid negative_result(i32n_output,i32n_value) range_error()\nblock negative_result(nr_output:mutbuf,nr_value:u64)\n  nr_zero:u64 = const() {\"value\":0}\n  nr_result:u64 = int.sub.wrap(nr_zero,nr_value)\n  jump publish(nr_output,nr_result)\nblock positive_check(ps_output:mutbuf,ps_value:u64)\n  ps_limit:u64 = const() {\"value\":9223372036854775807}\n  ps_valid:bool = compare.le(ps_value,ps_limit)\n  branch ps_valid positive_int32(ps_output,ps_value) range_error()\nblock positive_int32(i32p_output:mutbuf,i32p_value:u64)\n  i32p_limit:u64 = const() {\"value\":2147483647}\n  i32p_valid:bool = compare.le(i32p_value,i32p_limit)\n  branch i32p_valid publish(i32p_output,i32p_value) range_error()\nblock publish(pu_output:mutbuf,pu_value:u64)\n  pu_address_0:usize = const() {\"value\":0}\n  pu_shift_0:u64 = const() {\"value\":0}\n  pu_shifted_0:u64 = int.shr.checked(pu_value,pu_shift_0)\n  pu_octet_0:u8 = int.cast(pu_shifted_0) {\"mode\":\"wrap\"}\n  _ = buffer.store(pu_output,pu_address_0,pu_octet_0)\n  pu_address_1:usize = const() {\"value\":1}\n  pu_shift_1:u64 = const() {\"value\":8}\n  pu_shifted_1:u64 = int.shr.checked(pu_value,pu_shift_1)\n  pu_octet_1:u8 = int.cast(pu_shifted_1) {\"mode\":\"wrap\"}\n  _ = buffer.store(pu_output,pu_address_1,pu_octet_1)\n  pu_address_2:usize = const() {\"value\":2}\n  pu_shift_2:u64 = const() {\"value\":16}\n  pu_shifted_2:u64 = int.shr.checked(pu_value,pu_shift_2)\n  pu_octet_2:u8 = int.cast(pu_shifted_2) {\"mode\":\"wrap\"}\n  _ = buffer.store(pu_output,pu_address_2,pu_octet_2)\n  pu_address_3:usize = const() {\"value\":3}\n  pu_shift_3:u64 = const() {\"value\":24}\n  pu_shifted_3:u64 = int.shr.checked(pu_value,pu_shift_3)\n  pu_octet_3:u8 = int.cast(pu_shifted_3) {\"mode\":\"wrap\"}\n  _ = buffer.store(pu_output,pu_address_3,pu_octet_3)\n  pu_success:u64 = const() {\"value\":0}\n  ret(pu_success)\nblock invalid()\n  invalid_errno:u64 = const() {\"value\":18446744073709551594}\n  ret(invalid_errno)\nblock range_error()\n  range_errno:u64 = const() {\"value\":18446744073709551582}\n  ret(range_errno)\nend\nfn kstrto32_v1_nul(input:readbuf) -> (u64) effects(read,trap) entry(start)\nblock start(input:readbuf)\n  length:usize = buffer.len(input)\n  first:usize = const() {\"value\":0}\n  jump scan(input,length,first)\nblock scan(sc_input:readbuf,sc_length:usize,sc_index:usize)\n  sc_inside:bool = compare.lt(sc_index,sc_length)\n  branch sc_inside inspect(sc_input,sc_length,sc_index) absent()\nblock inspect(in_input:readbuf,in_length:usize,in_index:usize)\n  in_octet:u8 = buffer.load(in_input,in_index)\n  in_char:u64 = int.cast(in_octet) {\"mode\":\"wrap\"}\n  in_zero:u64 = const() {\"value\":0}\n  in_nul:bool = compare.eq(in_char,in_zero)\n  branch in_nul found(in_index) advance(in_input,in_length,in_index)\nblock advance(ad_input:readbuf,ad_length:usize,ad_index:usize)\n  ad_one:usize = const() {\"value\":1}\n  ad_next:usize = int.add.wrap(ad_index,ad_one)\n  jump scan(ad_input,ad_length,ad_next)\nblock found(fo_index:usize)\n  fo_result:u64 = int.cast(fo_index) {\"mode\":\"wrap\"}\n  ret(fo_result)\nblock absent()\n  ab_missing:u64 = const() {\"value\":18446744073709551615}\n  ret(ab_missing)\nend\nfn kstrto32_v1_at(input:readbuf,end_index:u64,index:u64) -> (u64) effects(read,trap) entry(start)\nblock start(input:readbuf,end_index:u64,index:u64)\n  at_inside:bool = compare.le(index,end_index)\n  branch at_inside load(input,index) beyond()\nblock load(lo_input:readbuf,lo_index:u64)\n  lo_address:usize = int.cast(lo_index) {\"mode\":\"wrap\"}\n  lo_octet:u8 = buffer.load(lo_input,lo_address)\n  lo_value:u64 = int.cast(lo_octet) {\"mode\":\"wrap\"}\n  ret(lo_value)\nblock beyond()\n  be_zero:u64 = const() {\"value\":0}\n  ret(be_zero)\nend\nfn kstrto32_v1_digit(character:u64) -> (u64) effects() entry(start)\nblock start(character:u64)\n  ascii_zero:u64 = const() {\"value\":48}\n  decimal_candidate:u64 = int.sub.wrap(character,ascii_zero)\n  decimal_maximum:u64 = const() {\"value\":9}\n  is_decimal:bool = compare.le(decimal_candidate,decimal_maximum)\n  branch is_decimal decimal(decimal_candidate) hexadecimal(character)\nblock decimal(de_digit:u64)\n  ret(de_digit)\nblock hexadecimal(he_character:u64)\n  he_lower_mask:u64 = const() {\"value\":32}\n  he_lower:u64 = bit.or(he_character,he_lower_mask)\n  he_ascii_a:u64 = const() {\"value\":97}\n  he_candidate:u64 = int.sub.wrap(he_lower,he_ascii_a)\n  he_maximum:u64 = const() {\"value\":5}\n  he_valid:bool = compare.le(he_candidate,he_maximum)\n  branch he_valid alphabetic(he_candidate) invalid()\nblock alphabetic(al_digit:u64)\n  al_ten:u64 = const() {\"value\":10}\n  al_result:u64 = int.add.wrap(al_digit,al_ten)\n  ret(al_result)\nblock invalid()\n  in_sentinel:u64 = const() {\"value\":16}\n  ret(in_sentinel)\nend\nfn kstrto32_v1_unsigned_radix(input:readbuf,end_index:u64,base:u64) -> (u64) effects(read,trap) entry(start)\nblock start(input:readbuf,end_index:u64,base:u64)\n  zero_index:u64 = const() {\"value\":0}\n  first_character:u64 = call(input,end_index,zero_index) {\"function\":\"kstrto32_v1_at\"}\n  plus_character:u64 = const() {\"value\":43}\n  has_plus:bool = compare.eq(first_character,plus_character)\n  branch has_plus after_plus(input,end_index,base) choose(input,end_index,base,zero_index)\nblock after_plus(ap_input:readbuf,ap_end:u64,ap_base:u64)\n  ap_first:u64 = const() {\"value\":1}\n  jump choose(ap_input,ap_end,ap_base,ap_first)\nblock choose(ch_input:readbuf,ch_end:u64,ch_base:u64,ch_first:u64)\n  ch_zero:u64 = const() {\"value\":0}\n  ch_auto:bool = compare.eq(ch_base,ch_zero)\n  branch ch_auto autodetect(ch_input,ch_end,ch_first) prefix(ch_input,ch_end,ch_base,ch_first)\nblock autodetect(au_input:readbuf,au_end:u64,au_first:u64)\n  au_char:u64 = call(au_input,au_end,au_first) {\"function\":\"kstrto32_v1_at\"}\n  au_ascii_zero:u64 = const() {\"value\":48}\n  au_leading_zero:bool = compare.eq(au_char,au_ascii_zero)\n  branch au_leading_zero auto_prefix(au_input,au_end,au_first) decimal(au_first)\nblock decimal(de_first:u64)\n  de_base:u64 = const() {\"value\":10}\n  jump encode(de_base,de_first)\nblock auto_prefix(ax_input:readbuf,ax_end:u64,ax_first:u64)\n  ax_one:u64 = const() {\"value\":1}\n  ax_second:u64 = int.add.wrap(ax_first,ax_one)\n  ax_char:u64 = call(ax_input,ax_end,ax_second) {\"function\":\"kstrto32_v1_at\"}\n  ax_lower_mask:u64 = const() {\"value\":32}\n  ax_lower:u64 = bit.or(ax_char,ax_lower_mask)\n  ax_x:u64 = const() {\"value\":120}\n  ax_is_x:bool = compare.eq(ax_lower,ax_x)\n  branch ax_is_x auto_digit(ax_input,ax_end,ax_first) octal(ax_first)\nblock auto_digit(axd_input:readbuf,axd_end:u64,axd_first:u64)\n  axd_two:u64 = const() {\"value\":2}\n  axd_third:u64 = int.add.wrap(axd_first,axd_two)\n  axd_char:u64 = call(axd_input,axd_end,axd_third) {\"function\":\"kstrto32_v1_at\"}\n  axd_digit:u64 = call(axd_char) {\"function\":\"kstrto32_v1_digit\"}\n  axd_limit:u64 = const() {\"value\":16}\n  axd_valid:bool = compare.lt(axd_digit,axd_limit)\n  branch axd_valid hexadecimal(axd_input,axd_end,axd_first) octal(axd_first)\nblock hexadecimal(he_input:readbuf,he_end:u64,he_first:u64)\n  he_base:u64 = const() {\"value\":16}\n  jump prefix(he_input,he_end,he_base,he_first)\nblock octal(oc_first:u64)\n  oc_base:u64 = const() {\"value\":8}\n  jump encode(oc_base,oc_first)\nblock prefix(pr_input:readbuf,pr_end:u64,pr_base:u64,pr_first:u64)\n  pr_sixteen:u64 = const() {\"value\":16}\n  pr_hex:bool = compare.eq(pr_base,pr_sixteen)\n  branch pr_hex prefix_zero(pr_input,pr_end,pr_base,pr_first) encode(pr_base,pr_first)\nblock prefix_zero(pz_input:readbuf,pz_end:u64,pz_base:u64,pz_first:u64)\n  pz_char:u64 = call(pz_input,pz_end,pz_first) {\"function\":\"kstrto32_v1_at\"}\n  pz_zero:u64 = const() {\"value\":48}\n  pz_match:bool = compare.eq(pz_char,pz_zero)\n  branch pz_match prefix_x(pz_input,pz_end,pz_base,pz_first) encode(pz_base,pz_first)\nblock prefix_x(px_input:readbuf,px_end:u64,px_base:u64,px_first:u64)\n  px_one:u64 = const() {\"value\":1}\n  px_second:u64 = int.add.wrap(px_first,px_one)\n  px_char:u64 = call(px_input,px_end,px_second) {\"function\":\"kstrto32_v1_at\"}\n  px_mask:u64 = const() {\"value\":32}\n  px_lower:u64 = bit.or(px_char,px_mask)\n  px_x:u64 = const() {\"value\":120}\n  px_match:bool = compare.eq(px_lower,px_x)\n  branch px_match skip_prefix(px_base,px_first) encode(px_base,px_first)\nblock skip_prefix(sp_base:u64,sp_first:u64)\n  sp_two:u64 = const() {\"value\":2}\n  sp_next:u64 = int.add.wrap(sp_first,sp_two)\n  jump encode(sp_base,sp_next)\nblock encode(en_base:u64,en_first:u64)\n  en_shift:u64 = const() {\"value\":8}\n  en_shifted:u64 = int.shl.checked(en_first,en_shift)\n  en_result:u64 = bit.or(en_shifted,en_base)\n  ret(en_result)\nend\nfn kstrto32_v1_signed_radix(input:readbuf,end_index:u64,base:u64) -> (u64) effects(read,trap) entry(start)\nblock start(input:readbuf,end_index:u64,base:u64)\n  zero_index:u64 = const() {\"value\":0}\n  first_character:u64 = call(input,end_index,zero_index) {\"function\":\"kstrto32_v1_at\"}\n  plus_character:u64 = const() {\"value\":43}\n  has_plus:bool = compare.eq(first_character,plus_character)\n  branch has_plus after_sign(input,end_index,base) check_minus(input,end_index,base,zero_index,first_character)\nblock check_minus(cm_input:readbuf,cm_end:u64,cm_base:u64,cm_zero:u64,cm_character:u64)\n  cm_minus:u64 = const() {\"value\":45}\n  cm_negative:bool = compare.eq(cm_character,cm_minus)\n  branch cm_negative after_sign(cm_input,cm_end,cm_base) choose(cm_input,cm_end,cm_base,cm_zero)\nblock after_sign(ap_input:readbuf,ap_end:u64,ap_base:u64)\n  ap_first:u64 = const() {\"value\":1}\n  jump choose(ap_input,ap_end,ap_base,ap_first)\nblock choose(ch_input:readbuf,ch_end:u64,ch_base:u64,ch_first:u64)\n  ch_zero:u64 = const() {\"value\":0}\n  ch_auto:bool = compare.eq(ch_base,ch_zero)\n  branch ch_auto autodetect(ch_input,ch_end,ch_first) prefix(ch_input,ch_end,ch_base,ch_first)\nblock autodetect(au_input:readbuf,au_end:u64,au_first:u64)\n  au_char:u64 = call(au_input,au_end,au_first) {\"function\":\"kstrto32_v1_at\"}\n  au_ascii_zero:u64 = const() {\"value\":48}\n  au_leading_zero:bool = compare.eq(au_char,au_ascii_zero)\n  branch au_leading_zero auto_prefix(au_input,au_end,au_first) decimal(au_first)\nblock decimal(de_first:u64)\n  de_base:u64 = const() {\"value\":10}\n  jump encode(de_base,de_first)\nblock auto_prefix(ax_input:readbuf,ax_end:u64,ax_first:u64)\n  ax_one:u64 = const() {\"value\":1}\n  ax_second:u64 = int.add.wrap(ax_first,ax_one)\n  ax_char:u64 = call(ax_input,ax_end,ax_second) {\"function\":\"kstrto32_v1_at\"}\n  ax_lower_mask:u64 = const() {\"value\":32}\n  ax_lower:u64 = bit.or(ax_char,ax_lower_mask)\n  ax_x:u64 = const() {\"value\":120}\n  ax_is_x:bool = compare.eq(ax_lower,ax_x)\n  branch ax_is_x auto_digit(ax_input,ax_end,ax_first) octal(ax_first)\nblock auto_digit(axd_input:readbuf,axd_end:u64,axd_first:u64)\n  axd_two:u64 = const() {\"value\":2}\n  axd_third:u64 = int.add.wrap(axd_first,axd_two)\n  axd_char:u64 = call(axd_input,axd_end,axd_third) {\"function\":\"kstrto32_v1_at\"}\n  axd_digit:u64 = call(axd_char) {\"function\":\"kstrto32_v1_digit\"}\n  axd_limit:u64 = const() {\"value\":16}\n  axd_valid:bool = compare.lt(axd_digit,axd_limit)\n  branch axd_valid hexadecimal(axd_input,axd_end,axd_first) octal(axd_first)\nblock hexadecimal(he_input:readbuf,he_end:u64,he_first:u64)\n  he_base:u64 = const() {\"value\":16}\n  jump prefix(he_input,he_end,he_base,he_first)\nblock octal(oc_first:u64)\n  oc_base:u64 = const() {\"value\":8}\n  jump encode(oc_base,oc_first)\nblock prefix(pr_input:readbuf,pr_end:u64,pr_base:u64,pr_first:u64)\n  pr_sixteen:u64 = const() {\"value\":16}\n  pr_hex:bool = compare.eq(pr_base,pr_sixteen)\n  branch pr_hex prefix_zero(pr_input,pr_end,pr_base,pr_first) encode(pr_base,pr_first)\nblock prefix_zero(pz_input:readbuf,pz_end:u64,pz_base:u64,pz_first:u64)\n  pz_char:u64 = call(pz_input,pz_end,pz_first) {\"function\":\"kstrto32_v1_at\"}\n  pz_zero:u64 = const() {\"value\":48}\n  pz_match:bool = compare.eq(pz_char,pz_zero)\n  branch pz_match prefix_x(pz_input,pz_end,pz_base,pz_first) encode(pz_base,pz_first)\nblock prefix_x(px_input:readbuf,px_end:u64,px_base:u64,px_first:u64)\n  px_one:u64 = const() {\"value\":1}\n  px_second:u64 = int.add.wrap(px_first,px_one)\n  px_char:u64 = call(px_input,px_end,px_second) {\"function\":\"kstrto32_v1_at\"}\n  px_mask:u64 = const() {\"value\":32}\n  px_lower:u64 = bit.or(px_char,px_mask)\n  px_x:u64 = const() {\"value\":120}\n  px_match:bool = compare.eq(px_lower,px_x)\n  branch px_match skip_prefix(px_base,px_first) encode(px_base,px_first)\nblock skip_prefix(sp_base:u64,sp_first:u64)\n  sp_two:u64 = const() {\"value\":2}\n  sp_next:u64 = int.add.wrap(sp_first,sp_two)\n  jump encode(sp_base,sp_next)\nblock encode(en_base:u64,en_first:u64)\n  en_shift:u64 = const() {\"value\":8}\n  en_shifted:u64 = int.shl.checked(en_first,en_shift)\n  en_result:u64 = bit.or(en_shifted,en_base)\n  ret(en_result)\nend\n"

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
    require(active is None and tuple(functions) == (
        *EXPORTS, "kstrto32_v1_nul", "kstrto32_v1_at", "kstrto32_v1_digit",
        "kstrto32_v1_unsigned_radix", "kstrto32_v1_signed_radix"), "exact seven-function scope")
    counts = {"functions": len(functions),
              "blocks": sum(line.startswith("block ") for line in text.splitlines()),
              "instructions": sum(line.startswith("  ") for line in text.splitlines())}
    require(counts == {"functions": 7, "blocks": 90, "instructions": 378},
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
