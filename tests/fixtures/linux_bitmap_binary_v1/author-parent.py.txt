#!/usr/bin/env python3
"""Deterministic bounded Linux bitmap bulk HIA and ABI author; no machine execution."""
import argparse
import hashlib
import json
import re
import stat
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = "src/linux_bitmap_bulk_v1.hepta"
ABI = "compatibility/native-linux-bitmap-bulk-v1-abi.json"
LINUX_LOCK = "compatibility/native-linux-bitmap-bulk-v1-linux-source-lock.json"
EXPORTS = ("native_linux_bitmap_zero32_v1","native_linux_bitmap_fill32_v1","native_linux_bitmap_copy32_v1","native_linux_bitmap_zero64_v1","native_linux_bitmap_fill64_v1","native_linux_bitmap_copy64_v1",)
CORE_PATHS = (
    SOURCE, ABI, LINUX_LOCK, "tools/author_linux_bitmap_bulk_v1.py",
    "tests/linux_bitmap_bulk_v1_reference.py", "tests/linux_bitmap_bulk_v1_cases.py",
    "tests/linux_bitmap_bulk_v1_text.py", "tests/test_linux_bitmap_bulk_v1.py",
    "docs/native-linux-bitmap-bulk-v1.md",
    "tests/fixtures/linux_bitmap_bulk_v1/author-whole-inverse.json",
    "tests/fixtures/linux_bitmap_bulk_v1/controls-whole-inverse.json",
)

PINS = json.loads(r'''[
  {
    "path": "tests/linux_reference/bitmap_bulk_locked/include/linux/bitmap.h",
    "bytes": 31839,
    "sha256": "394f0003abc46eae306b4eaacf1467aaa5afed74618b2585945a5848f822d38f",
    "git_blob": "7df1573a409c3c4959d119c337672965e27d5102",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bulk_locked/include/linux/align.h",
    "bytes": 139,
    "sha256": "4da2b94e368dab1745dc81e83bd29f580c6620e4f3fa19c871a77b10c31bee36",
    "git_blob": "55debf105a5d610c592e5c53a4153018ea1ae2c6",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bulk_locked/include/vdso/align.h",
    "bytes": 551,
    "sha256": "8e7ce9486c193d4a46395d4f14d56c01a0f9e06e95fd4d5bdd9b35a236d98ff8",
    "git_blob": "02dd8626b5c5aa59d2ee0b15799b6e9adb343f65",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bulk_locked/include/vdso/const.h",
    "bytes": 196,
    "sha256": "063bec23979bceeb3207d1778776bd86eb44d0f5dd6e30b2b4c39cedc2e32490",
    "git_blob": "94b385ad438d3c0e1f120c89a9147cdbac1166b3",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bulk_locked/include/uapi/linux/const.h",
    "bytes": 2185,
    "sha256": "806c87c44e0a1a267b996c669ef36faeec94fee46bc4513f0d332d2169718855",
    "git_blob": "565f309b9df8b158b8c5f91ccec25b55e957480d",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bulk_locked/include/linux/const.h",
    "bytes": 100,
    "sha256": "17aaf8663019f1988881952a031fa12aefa9127af9ea1d546202af632b2f0adf",
    "git_blob": "81b8aae5a8559c9fabf0665c48d8e8659db4f239",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bulk_locked/include/asm-generic/bitsperlong.h",
    "bytes": 1466,
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b",
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bulk_locked/arch/x86/include/uapi/asm/bitsperlong.h",
    "bytes": 321,
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43",
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bulk_locked/include/uapi/asm-generic/bitsperlong.h",
    "bytes": 1107,
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6",
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bulk_locked/include/linux/bits.h",
    "bytes": 2901,
    "sha256": "6a9733a90bf9287535cbe4b5da6362d7107c1fc505bf2b24186ac3c7f514a77c",
    "git_blob": "b7509f15718e620d5508040e84c456c9ce96618f",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bulk_locked/include/linux/bitops.h",
    "bytes": 10494,
    "sha256": "fdee528a2e2a17a568d305dd40cfa6f1bea510e155a0ed32df53bfda47a45209",
    "git_blob": "657eab2725ceff50516fd807458620c5ea5a1b86",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bulk_locked/include/linux/string.h",
    "bytes": 19201,
    "sha256": "4dbc380b35f81d4e3992abae48fbb23b4f392fd28f633d0d96114be166d5dfd5",
    "git_blob": "5702daca4326b7ebbfcecf6a84f710fe75ef8542",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bulk_locked/lib/string.c",
    "bytes": 18566,
    "sha256": "708fd782a7c09e0b04b2eafa87007004ffb81283e0ac37941f59738a9288f497",
    "git_blob": "a3778d5aab4afd2a1f1449ef8984ee6e33d8d56c",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bulk_locked/include/linux/types.h",
    "bytes": 7039,
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6",
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bulk_locked/include/asm-generic/int-ll64.h",
    "bytes": 863,
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a",
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bulk_locked/include/uapi/asm-generic/int-ll64.h",
    "bytes": 879,
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc",
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bulk_locked/include/uapi/asm-generic/types.h",
    "bytes": 248,
    "sha256": "e768a8355242ccf2c18e629ff7cebd9cbeda19e7f6823e16f163efa02ce29d35",
    "git_blob": "7ad4dd01b8bf06ea32de159e04ab96bf2396dec0",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bulk_locked/include/uapi/linux/types.h",
    "bytes": 2035,
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd",
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bulk_locked/include/linux/errno.h",
    "bytes": 1481,
    "sha256": "e49469284a3014e6cbca27f852a75e4e540818d38b33edff7eb2c4fe8dd268c6",
    "git_blob": "8b0c754bab02562b28ac7e7a539c7652764cdbb7",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bulk_locked/include/uapi/linux/errno.h",
    "bytes": 23,
    "sha256": "a47fb2f49bce0546a1e88805cec954338abb1b2ac87de042166e8e3a74b23261",
    "git_blob": "70f2bd34e3354bc551ae6d0481f752c642ad6a40",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bulk_locked/include/uapi/asm-generic/errno-base.h",
    "bytes": 1612,
    "sha256": "2c148e92b8318deeb767fabd60822113e575ee664ff09a1873aed8f7a495793c",
    "git_blob": "9653140bff92dd2ee5a261a66dfe6c5687c3e956",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bulk_locked/include/uapi/asm-generic/errno.h",
    "bytes": 5826,
    "sha256": "66a5ad60566fdd62e41701bcfc42bfeca5e5696ad1d47d78981575e0c51622be",
    "git_blob": "bd78e69e0a43f190dffb9870e9cc68d5391f2b8d",
    "mode": 420
  },
  {
    "path": "compatibility/hia-link-disjoint-toolchain-lock.json",
    "bytes": 4436,
    "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04",
    "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_bulk_v1/typed-parent.py.txt",
    "bytes": 17701,
    "sha256": "a100af28f87ccd15d043aada50c03d3a5bbf01ce9d77aecbcb2c718fd458b2d7",
    "git_blob": "ebb3709c44e5245bb4cbdc3f88d75831c71b10e0",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_bulk_v1/author-parent.py.txt",
    "bytes": 80934,
    "sha256": "8e1d93b2e17463bd38aa8bcf6dde7080df5c62db4c6cf580281c1c25deb02a87",
    "git_blob": "1dc1da1dd1646145a152cbe8f6e99965c7aebef4",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_bulk_v1/controls-parent.py.txt",
    "bytes": 61021,
    "sha256": "48c0290c0d0c3d0982d2e3299fe8b2086a612f1fa7a9adf44600b540fef6809b",
    "git_blob": "88109d994ce763d4639d1d863c86dac6ee1b0cca",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_bulk_v1/literal-goldens.py.txt",
    "bytes": 18302,
    "sha256": "d4dfa2292b359df41e031227c141114aa36cd41e8901c59b6d98acb9cfa49d12",
    "git_blob": "f1ea06fe278a8747f9613818a48cf3a2d28cd2d4",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_bulk_v1/typed-whole-inverse.json",
    "bytes": 2478,
    "sha256": "2e37b3b7724255c222a70e4f08973331514c5b84c090c173591639e7623cf163",
    "git_blob": "6bf202f99f399e88e2f4ccf1d0f394f714383b1c",
    "mode": 420
  }
]''')
LINUX_LOCK_BYTES = "{\n  \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n  \"definitions\": [\n    {\n      \"bytes\": 73,\n      \"first_line\": 239,\n      \"git_blob\": \"440b0351e892f391882e7389073517eacdabb2bb\",\n      \"mode\": 420,\n      \"sha256\": \"5f72d67a27c5815dcfd3811d7fcec48e1857fe00cdb936415a54deadf142028a\",\n      \"text\": \"#define bitmap_size(nbits)\\t(ALIGN(nbits, BITS_PER_LONG) / BITS_PER_BYTE)\\n\",\n      \"upstream_path\": \"include/linux/bitmap.h\"\n    },\n    {\n      \"bytes\": 197,\n      \"first_line\": 241,\n      \"git_blob\": \"2968c51869d48434a777fd355f7da45e94751db7\",\n      \"mode\": 420,\n      \"sha256\": \"683061c1d671186a2a74b7df8bb7baf6b229d26e87f53728513a21aed75cc47d\",\n      \"text\": \"static __always_inline void bitmap_zero(unsigned long *dst, unsigned int nbits)\\n{\\n\\tunsigned int len = bitmap_size(nbits);\\n\\n\\tif (small_const_nbits(nbits))\\n\\t\\t*dst = 0;\\n\\telse\\n\\t\\tmemset(dst, 0, len);\\n}\\n\",\n      \"upstream_path\": \"include/linux/bitmap.h\"\n    },\n    {\n      \"bytes\": 203,\n      \"first_line\": 251,\n      \"git_blob\": \"8f6fcac47149fcb022a520a42fb2704e70b1b7d1\",\n      \"mode\": 420,\n      \"sha256\": \"bff227f7bdbf9e64b7027157ddcde673c8ae8d7c54dd051fa4138c877f319384\",\n      \"text\": \"static __always_inline void bitmap_fill(unsigned long *dst, unsigned int nbits)\\n{\\n\\tunsigned int len = bitmap_size(nbits);\\n\\n\\tif (small_const_nbits(nbits))\\n\\t\\t*dst = ~0UL;\\n\\telse\\n\\t\\tmemset(dst, 0xff, len);\\n}\\n\",\n      \"upstream_path\": \"include/linux/bitmap.h\"\n    },\n    {\n      \"bytes\": 228,\n      \"first_line\": 261,\n      \"git_blob\": \"149efa2958525cb889891cb84509bad8bb5d880c\",\n      \"mode\": 420,\n      \"sha256\": \"75d76ba7412ea627830c21cf90ad7e70532fdcfb44708f9afb44638724904547\",\n      \"text\": \"static __always_inline\\nvoid bitmap_copy(unsigned long *dst, const unsigned long *src, unsigned int nbits)\\n{\\n\\tunsigned int len = bitmap_size(nbits);\\n\\n\\tif (small_const_nbits(nbits))\\n\\t\\t*dst = *src;\\n\\telse\\n\\t\\tmemcpy(dst, src, len);\\n}\\n\",\n      \"upstream_path\": \"include/linux/bitmap.h\"\n    },\n    {\n      \"bytes\": 109,\n      \"first_line\": 44,\n      \"git_blob\": \"dfff1006c5ef8398a63eb43474c7dd742b6219ea\",\n      \"mode\": 420,\n      \"sha256\": \"7a46d7baeb5b5baa6d6f24dc3ef2785c4514a609e71a95e1884b3c5a002b23ed\",\n      \"text\": \"#define small_const_nbits(nbits) \\\\\\n\\t(__builtin_constant_p(nbits) && (nbits) <= BITS_PER_LONG && (nbits) > 0)\\n\",\n      \"upstream_path\": \"include/asm-generic/bitsperlong.h\"\n    },\n    {\n      \"bytes\": 46,\n      \"first_line\": 8,\n      \"git_blob\": \"beb974ca89762591b93a68304505d2909cbdb0bd\",\n      \"mode\": 420,\n      \"sha256\": \"52bb5d0a5ca124cf0c26bb71e3ac8c5224daa4dbf3a041d02f28cda069b21d90\",\n      \"text\": \"#define ALIGN(x, a)\\t\\t__ALIGN_KERNEL((x), (a))\\n\",\n      \"upstream_path\": \"include/vdso/align.h\"\n    },\n    {\n      \"bytes\": 140,\n      \"first_line\": 48,\n      \"git_blob\": \"6867f43f1e5559bbc87500cae925b90f0f30e345\",\n      \"mode\": 420,\n      \"sha256\": \"d7f9db64200e433a6605148fa4258da1a9fa56672211e35563e5ee5475eed8a5\",\n      \"text\": \"#define __ALIGN_KERNEL(x, a)\\t\\t__ALIGN_KERNEL_MASK(x, (__typeof__(x))(a) - 1)\\n#define __ALIGN_KERNEL_MASK(x, mask)\\t(((x) + (mask)) & ~(mask))\",\n      \"upstream_path\": \"include/uapi/linux/const.h\"\n    },\n    {\n      \"bytes\": 25,\n      \"first_line\": 12,\n      \"git_blob\": \"03b05dcdc7a1d3ae23bce50b5668467ab2c5dec2\",\n      \"mode\": 420,\n      \"sha256\": \"3b3f26306e090cd3488befd944b5c961e1ca589ca5d66f39b3358622b3115c08\",\n      \"text\": \"#define BITS_PER_BYTE\\t\\t8\\n\",\n      \"upstream_path\": \"include/linux/bits.h\"\n    },\n    {\n      \"bytes\": 103,\n      \"first_line\": 516,\n      \"git_blob\": \"aed3e5411a2993b66f2d482c9d514aa3f2183ff4\",\n      \"mode\": 420,\n      \"sha256\": \"d9862fcf31b992b9fd374c9b8d26dec4e02622e692b698b6bc61e85bb75c18a4\",\n      \"text\": \"void *memset(void *s, int c, size_t count)\\n{\\n\\tchar *xs = s;\\n\\n\\twhile (count--)\\n\\t\\t*xs++ = c;\\n\\treturn s;\\n}\",\n      \"upstream_path\": \"lib/string.c\"\n    },\n    {\n      \"bytes\": 149,\n      \"first_line\": 603,\n      \"git_blob\": \"18df684ab420bf656a2e45826fd57d62d84868f0\",\n      \"mode\": 420,\n      \"sha256\": \"8d6eeb54ed4a856d9862546f451c062c9f81e4f45acdf71d51f06ff8a548e93a\",\n      \"text\": \"void *memcpy(void *dest, const void *src, size_t count)\\n{\\n\\tchar *tmp = dest;\\n\\tconst char *s = src;\\n\\n\\twhile (count--)\\n\\t\\t*tmp++ = *s++;\\n\\treturn dest;\\n}\",\n      \"upstream_path\": \"lib/string.c\"\n    }\n  ],\n  \"exact_source_notes\": [\n    \"bitmap_size uses ALIGN with typeof(nbits), an unsigned int; nbits<=32768 prevents the original u32 addition overflow on admitted nonzero inputs.\",\n    \"Zero nbits takes the generic zero-length memset/memcpy path; small_const_nbits excludes zero.\",\n    \"Full unsigned-long tail bytes are written or copied, never masked.\",\n    \"Source and destination copying is restricted to disjoint resident roots.\"\n  ],\n  \"files\": [\n    {\n      \"bytes\": 31839,\n      \"git_blob\": \"7df1573a409c3c4959d119c337672965e27d5102\",\n      \"local_path\": \"tests/linux_reference/bitmap_bulk_locked/include/linux/bitmap.h\",\n      \"mode\": 420,\n      \"sha256\": \"394f0003abc46eae306b4eaacf1467aaa5afed74618b2585945a5848f822d38f\",\n      \"upstream_path\": \"include/linux/bitmap.h\"\n    },\n    {\n      \"bytes\": 139,\n      \"git_blob\": \"55debf105a5d610c592e5c53a4153018ea1ae2c6\",\n      \"local_path\": \"tests/linux_reference/bitmap_bulk_locked/include/linux/align.h\",\n      \"mode\": 420,\n      \"sha256\": \"4da2b94e368dab1745dc81e83bd29f580c6620e4f3fa19c871a77b10c31bee36\",\n      \"upstream_path\": \"include/linux/align.h\"\n    },\n    {\n      \"bytes\": 551,\n      \"git_blob\": \"02dd8626b5c5aa59d2ee0b15799b6e9adb343f65\",\n      \"local_path\": \"tests/linux_reference/bitmap_bulk_locked/include/vdso/align.h\",\n      \"mode\": 420,\n      \"sha256\": \"8e7ce9486c193d4a46395d4f14d56c01a0f9e06e95fd4d5bdd9b35a236d98ff8\",\n      \"upstream_path\": \"include/vdso/align.h\"\n    },\n    {\n      \"bytes\": 196,\n      \"git_blob\": \"94b385ad438d3c0e1f120c89a9147cdbac1166b3\",\n      \"local_path\": \"tests/linux_reference/bitmap_bulk_locked/include/vdso/const.h\",\n      \"mode\": 420,\n      \"sha256\": \"063bec23979bceeb3207d1778776bd86eb44d0f5dd6e30b2b4c39cedc2e32490\",\n      \"upstream_path\": \"include/vdso/const.h\"\n    },\n    {\n      \"bytes\": 2185,\n      \"git_blob\": \"565f309b9df8b158b8c5f91ccec25b55e957480d\",\n      \"local_path\": \"tests/linux_reference/bitmap_bulk_locked/include/uapi/linux/const.h\",\n      \"mode\": 420,\n      \"sha256\": \"806c87c44e0a1a267b996c669ef36faeec94fee46bc4513f0d332d2169718855\",\n      \"upstream_path\": \"include/uapi/linux/const.h\"\n    },\n    {\n      \"bytes\": 100,\n      \"git_blob\": \"81b8aae5a8559c9fabf0665c48d8e8659db4f239\",\n      \"local_path\": \"tests/linux_reference/bitmap_bulk_locked/include/linux/const.h\",\n      \"mode\": 420,\n      \"sha256\": \"17aaf8663019f1988881952a031fa12aefa9127af9ea1d546202af632b2f0adf\",\n      \"upstream_path\": \"include/linux/const.h\"\n    },\n    {\n      \"bytes\": 1466,\n      \"git_blob\": \"90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0\",\n      \"local_path\": \"tests/linux_reference/bitmap_bulk_locked/include/asm-generic/bitsperlong.h\",\n      \"mode\": 420,\n      \"sha256\": \"58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b\",\n      \"upstream_path\": \"include/asm-generic/bitsperlong.h\"\n    },\n    {\n      \"bytes\": 321,\n      \"git_blob\": \"5d72c84588388793d0d54a21b8252c48af3347d6\",\n      \"local_path\": \"tests/linux_reference/bitmap_bulk_locked/arch/x86/include/uapi/asm/bitsperlong.h\",\n      \"mode\": 420,\n      \"sha256\": \"8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43\",\n      \"upstream_path\": \"arch/x86/include/uapi/asm/bitsperlong.h\"\n    },\n    {\n      \"bytes\": 1107,\n      \"git_blob\": \"fadb3f857f2855db40dca88333d977e6a51b4c11\",\n      \"local_path\": \"tests/linux_reference/bitmap_bulk_locked/include/uapi/asm-generic/bitsperlong.h\",\n      \"mode\": 420,\n      \"sha256\": \"fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6\",\n      \"upstream_path\": \"include/uapi/asm-generic/bitsperlong.h\"\n    },\n    {\n      \"bytes\": 2901,\n      \"git_blob\": \"b7509f15718e620d5508040e84c456c9ce96618f\",\n      \"local_path\": \"tests/linux_reference/bitmap_bulk_locked/include/linux/bits.h\",\n      \"mode\": 420,\n      \"sha256\": \"6a9733a90bf9287535cbe4b5da6362d7107c1fc505bf2b24186ac3c7f514a77c\",\n      \"upstream_path\": \"include/linux/bits.h\"\n    },\n    {\n      \"bytes\": 10494,\n      \"git_blob\": \"657eab2725ceff50516fd807458620c5ea5a1b86\",\n      \"local_path\": \"tests/linux_reference/bitmap_bulk_locked/include/linux/bitops.h\",\n      \"mode\": 420,\n      \"sha256\": \"fdee528a2e2a17a568d305dd40cfa6f1bea510e155a0ed32df53bfda47a45209\",\n      \"upstream_path\": \"include/linux/bitops.h\"\n    },\n    {\n      \"bytes\": 19201,\n      \"git_blob\": \"5702daca4326b7ebbfcecf6a84f710fe75ef8542\",\n      \"local_path\": \"tests/linux_reference/bitmap_bulk_locked/include/linux/string.h\",\n      \"mode\": 420,\n      \"sha256\": \"4dbc380b35f81d4e3992abae48fbb23b4f392fd28f633d0d96114be166d5dfd5\",\n      \"upstream_path\": \"include/linux/string.h\"\n    },\n    {\n      \"bytes\": 18566,\n      \"git_blob\": \"a3778d5aab4afd2a1f1449ef8984ee6e33d8d56c\",\n      \"local_path\": \"tests/linux_reference/bitmap_bulk_locked/lib/string.c\",\n      \"mode\": 420,\n      \"sha256\": \"708fd782a7c09e0b04b2eafa87007004ffb81283e0ac37941f59738a9288f497\",\n      \"upstream_path\": \"lib/string.c\"\n    },\n    {\n      \"bytes\": 7039,\n      \"git_blob\": \"53e0adca4b9fb516e5b7bbcaadeced855fa567b2\",\n      \"local_path\": \"tests/linux_reference/bitmap_bulk_locked/include/linux/types.h\",\n      \"mode\": 420,\n      \"sha256\": \"d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6\",\n      \"upstream_path\": \"include/linux/types.h\"\n    },\n    {\n      \"bytes\": 863,\n      \"git_blob\": \"a248545f1e18ca3919a3971fa2df23ec09194807\",\n      \"local_path\": \"tests/linux_reference/bitmap_bulk_locked/include/asm-generic/int-ll64.h\",\n      \"mode\": 420,\n      \"sha256\": \"6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a\",\n      \"upstream_path\": \"include/asm-generic/int-ll64.h\"\n    },\n    {\n      \"bytes\": 879,\n      \"git_blob\": \"1ed06964257c384b9a8cb0df90a650d043f8f232\",\n      \"local_path\": \"tests/linux_reference/bitmap_bulk_locked/include/uapi/asm-generic/int-ll64.h\",\n      \"mode\": 420,\n      \"sha256\": \"faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc\",\n      \"upstream_path\": \"include/uapi/asm-generic/int-ll64.h\"\n    },\n    {\n      \"bytes\": 248,\n      \"git_blob\": \"7ad4dd01b8bf06ea32de159e04ab96bf2396dec0\",\n      \"local_path\": \"tests/linux_reference/bitmap_bulk_locked/include/uapi/asm-generic/types.h\",\n      \"mode\": 420,\n      \"sha256\": \"e768a8355242ccf2c18e629ff7cebd9cbeda19e7f6823e16f163efa02ce29d35\",\n      \"upstream_path\": \"include/uapi/asm-generic/types.h\"\n    },\n    {\n      \"bytes\": 2035,\n      \"git_blob\": \"48b933938877d95d6c2a412ed2d7b2e62ace2797\",\n      \"local_path\": \"tests/linux_reference/bitmap_bulk_locked/include/uapi/linux/types.h\",\n      \"mode\": 420,\n      \"sha256\": \"f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd\",\n      \"upstream_path\": \"include/uapi/linux/types.h\"\n    },\n    {\n      \"bytes\": 1481,\n      \"git_blob\": \"8b0c754bab02562b28ac7e7a539c7652764cdbb7\",\n      \"local_path\": \"tests/linux_reference/bitmap_bulk_locked/include/linux/errno.h\",\n      \"mode\": 420,\n      \"sha256\": \"e49469284a3014e6cbca27f852a75e4e540818d38b33edff7eb2c4fe8dd268c6\",\n      \"upstream_path\": \"include/linux/errno.h\"\n    },\n    {\n      \"bytes\": 23,\n      \"git_blob\": \"70f2bd34e3354bc551ae6d0481f752c642ad6a40\",\n      \"local_path\": \"tests/linux_reference/bitmap_bulk_locked/include/uapi/linux/errno.h\",\n      \"mode\": 420,\n      \"sha256\": \"a47fb2f49bce0546a1e88805cec954338abb1b2ac87de042166e8e3a74b23261\",\n      \"upstream_path\": \"include/uapi/linux/errno.h\"\n    },\n    {\n      \"bytes\": 1612,\n      \"git_blob\": \"9653140bff92dd2ee5a261a66dfe6c5687c3e956\",\n      \"local_path\": \"tests/linux_reference/bitmap_bulk_locked/include/uapi/asm-generic/errno-base.h\",\n      \"mode\": 420,\n      \"sha256\": \"2c148e92b8318deeb767fabd60822113e575ee664ff09a1873aed8f7a495793c\",\n      \"upstream_path\": \"include/uapi/asm-generic/errno-base.h\"\n    },\n    {\n      \"bytes\": 5826,\n      \"git_blob\": \"bd78e69e0a43f190dffb9870e9cc68d5391f2b8d\",\n      \"local_path\": \"tests/linux_reference/bitmap_bulk_locked/include/uapi/asm-generic/errno.h\",\n      \"mode\": 420,\n      \"sha256\": \"66a5ad60566fdd62e41701bcfc42bfeca5e5696ad1d47d78981575e0c51622be\",\n      \"upstream_path\": \"include/uapi/asm-generic/errno.h\"\n    }\n  ],\n  \"repository\": \"gregkh/linux\",\n  \"schema\": \"heptakernel.native-linux-bitmap-bulk-source-lock.v1\",\n  \"scope\": \"Bounded stable captured-byte leaf, numeric unsigned-long widths 32 and 64; nbits unsigned int low32 in both.\",\n  \"selected_functions\": [\n    \"bitmap_zero\",\n    \"bitmap_fill\",\n    \"bitmap_copy\"\n  ]\n}\n"
ABI_BYTES = "{\n  \"admission_order\": [\n    \"Require every supplied view length <=4096 before any data access.\",\n    \"Normalize raw nbits to unsigned int low32 for both numeric profiles.\",\n    \"Zero normalized nbits succeeds with no byte load/store, including zero-length views.\",\n    \"Require nonzero nbits <=32768 before any rounding; out-of-bound u32 ALIGN wrap is outside this explicit admission domain.\",\n    \"Require ceil(nbits/W)*(W/8) complete bytes in destination and, for copy, in captured source.\",\n    \"Modify all bytes through the complete word boundary, including tail bits beyond nbits, and preserve the entire remaining destination allocation.\"\n  ],\n  \"default_runtime_integrated\": false,\n  \"exact_cost\": {\n    \"N\": \"complete required byte extent, 4..4096 or 8..4096\",\n    \"copy_empty\": \"15 instructions; 4 blocks; 0 loads/stores\",\n    \"copy_max_instructions\": 20517,\n    \"copy_nonempty\": \"37+5*N instructions; N+8 blocks; N loads, N stores\",\n    \"fill_or_zero_empty\": \"11 instructions; 3 blocks; 0 loads/stores\",\n    \"fill_or_zero_max_instructions\": 16414,\n    \"fill_or_zero_nonempty\": \"30+4*N instructions; N+6 blocks; 0 loads, N stores\",\n    \"max_blocks\": 4104\n  },\n  \"expected_metadata_bytes\": 1952,\n  \"export_count\": 6,\n  \"exports\": [\n    {\n      \"effect_mask\": 12,\n      \"effects\": [\n        \"write\",\n        \"trap\"\n      ],\n      \"metadata_contract\": 1,\n      \"name\": \"native_linux_bitmap_zero32_v1\",\n      \"normalization\": \"raw_nbits modulo 2^32 in both profiles\",\n      \"operation\": \"zero\",\n      \"output_argument_index\": 0,\n      \"parameter_codes\": [\n        7,\n        1\n      ],\n      \"parameters\": [\n        \"destination:mutbuf\",\n        \"raw_nbits:u64\"\n      ],\n      \"result\": \"u64\",\n      \"result_code\": 1,\n      \"scalar_register_words\": 3,\n      \"unsigned_int_bits\": 32,\n      \"unsigned_long_bits\": 32\n    },\n    {\n      \"effect_mask\": 12,\n      \"effects\": [\n        \"write\",\n        \"trap\"\n      ],\n      \"metadata_contract\": 1,\n      \"name\": \"native_linux_bitmap_fill32_v1\",\n      \"normalization\": \"raw_nbits modulo 2^32 in both profiles\",\n      \"operation\": \"fill\",\n      \"output_argument_index\": 0,\n      \"parameter_codes\": [\n        7,\n        1\n      ],\n      \"parameters\": [\n        \"destination:mutbuf\",\n        \"raw_nbits:u64\"\n      ],\n      \"result\": \"u64\",\n      \"result_code\": 1,\n      \"scalar_register_words\": 3,\n      \"unsigned_int_bits\": 32,\n      \"unsigned_long_bits\": 32\n    },\n    {\n      \"effect_mask\": 14,\n      \"effects\": [\n        \"read\",\n        \"write\",\n        \"trap\"\n      ],\n      \"metadata_contract\": 1,\n      \"name\": \"native_linux_bitmap_copy32_v1\",\n      \"normalization\": \"raw_nbits modulo 2^32 in both profiles\",\n      \"operation\": \"copy\",\n      \"output_argument_index\": 1,\n      \"parameter_codes\": [\n        6,\n        7,\n        1\n      ],\n      \"parameters\": [\n        \"captured:readbuf\",\n        \"destination:mutbuf\",\n        \"raw_nbits:u64\"\n      ],\n      \"result\": \"u64\",\n      \"result_code\": 1,\n      \"scalar_register_words\": 5,\n      \"unsigned_int_bits\": 32,\n      \"unsigned_long_bits\": 32\n    },\n    {\n      \"effect_mask\": 12,\n      \"effects\": [\n        \"write\",\n        \"trap\"\n      ],\n      \"metadata_contract\": 1,\n      \"name\": \"native_linux_bitmap_zero64_v1\",\n      \"normalization\": \"raw_nbits modulo 2^32 in both profiles\",\n      \"operation\": \"zero\",\n      \"output_argument_index\": 0,\n      \"parameter_codes\": [\n        7,\n        1\n      ],\n      \"parameters\": [\n        \"destination:mutbuf\",\n        \"raw_nbits:u64\"\n      ],\n      \"result\": \"u64\",\n      \"result_code\": 1,\n      \"scalar_register_words\": 3,\n      \"unsigned_int_bits\": 32,\n      \"unsigned_long_bits\": 64\n    },\n    {\n      \"effect_mask\": 12,\n      \"effects\": [\n        \"write\",\n        \"trap\"\n      ],\n      \"metadata_contract\": 1,\n      \"name\": \"native_linux_bitmap_fill64_v1\",\n      \"normalization\": \"raw_nbits modulo 2^32 in both profiles\",\n      \"operation\": \"fill\",\n      \"output_argument_index\": 0,\n      \"parameter_codes\": [\n        7,\n        1\n      ],\n      \"parameters\": [\n        \"destination:mutbuf\",\n        \"raw_nbits:u64\"\n      ],\n      \"result\": \"u64\",\n      \"result_code\": 1,\n      \"scalar_register_words\": 3,\n      \"unsigned_int_bits\": 32,\n      \"unsigned_long_bits\": 64\n    },\n    {\n      \"effect_mask\": 14,\n      \"effects\": [\n        \"read\",\n        \"write\",\n        \"trap\"\n      ],\n      \"metadata_contract\": 1,\n      \"name\": \"native_linux_bitmap_copy64_v1\",\n      \"normalization\": \"raw_nbits modulo 2^32 in both profiles\",\n      \"operation\": \"copy\",\n      \"output_argument_index\": 1,\n      \"parameter_codes\": [\n        6,\n        7,\n        1\n      ],\n      \"parameters\": [\n        \"captured:readbuf\",\n        \"destination:mutbuf\",\n        \"raw_nbits:u64\"\n      ],\n      \"result\": \"u64\",\n      \"result_code\": 1,\n      \"scalar_register_words\": 5,\n      \"unsigned_int_bits\": 32,\n      \"unsigned_long_bits\": 64\n    }\n  ],\n  \"failure_preserves_entire_output_root\": true,\n  \"full_linux_acceptance\": \"HOLD\",\n  \"import_count\": 0,\n  \"imports\": [],\n  \"input_domain\": \"Stable resident contiguous byte views of at most 4096 bytes; exact full raw-u64 scalar carrier; separate source/destination ownership for copy.\",\n  \"linux_reference\": {\n    \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n    \"lock\": \"compatibility/native-linux-bitmap-bulk-v1-linux-source-lock.json\"\n  },\n  \"linux_source_lock\": \"compatibility/native-linux-bitmap-bulk-v1-linux-source-lock.json\",\n  \"metadata_contract\": 1,\n  \"output\": {\n    \"dynamic_bytes\": true,\n    \"failure_errno\": {\n      \"invalid\": -22\n    },\n    \"failure_return_u64\": {\n      \"invalid\": \"18446744073709551594\"\n    },\n    \"in_place\": true,\n    \"outside_extent\": \"Every destination byte beyond ceil(low32(nbits)/W)*(W/8), including both external guards, is unchanged.\",\n    \"success_status\": 0\n  },\n  \"preconditions\": [\n    \"The destination is exclusively borrowed for the synchronous call.\",\n    \"Copy source and destination have disjoint roots; memcpy overlap is not modeled.\",\n    \"No concurrent mutation, device memory, faulting pointers, kernel state, allocation or synchronization is modeled.\"\n  ],\n  \"profile\": \"hepta.hia.program.disjoint.v1\",\n  \"qualification\": {\n    \"new_guest_boots\": 0,\n    \"new_hia_compilations\": 0,\n    \"new_library_loads\": 0,\n    \"new_native_calls\": 0,\n    \"stage\": \"unexecuted_source_candidate\"\n  },\n  \"schema\": \"heptakernel.native-linux-bitmap-bulk-v1-abi.v1\",\n  \"source\": \"src/linux_bitmap_bulk_v1.hepta\",\n  \"source_counts\": {\n    \"blocks\": 52,\n    \"functions\": 6,\n    \"instructions\": 232\n  },\n  \"source_identity\": {\n    \"bytes\": 15021,\n    \"git_blob\": \"959e087657b6491a0e7150882a1cbdebf71d5f8d\",\n    \"sha256\": \"2b8645ec9e81c7fdcc7d8ce6565be30908b286651e8b7e119b7d2655d5d198d6\"\n  },\n  \"source_interpreter_bounds\": {\n    \"active_frames\": 1,\n    \"block_fuel\": 8192,\n    \"blocks_per_function\": 32,\n    \"instruction_fuel\": 65536,\n    \"instructions_per_block\": 16,\n    \"max_source_bytes\": 65536,\n    \"max_source_lines\": 1024\n  },\n  \"support_notes\": [\n    \"Linux bitmap_zero/fill/copy return void; success 0 and encoded EINVAL are this bounded wrapper's explicit status.\",\n    \"The 32/64 profile selects unsigned-long byte extent, not a claim of an executed 32-bit native ABI.\",\n    \"Compile-time small_const_nbits and ordinary runtime branches have identical complete-byte results on admitted inputs.\",\n    \"This leaf does not implement bitmap allocation, cpumask integration, synchronization or the complete Linux bitmap subsystem.\"\n  ]\n}\n"
PUBLIC_SOURCE = "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(native_linux_bitmap_zero32_v1,native_linux_bitmap_fill32_v1,native_linux_bitmap_copy32_v1,native_linux_bitmap_zero64_v1,native_linux_bitmap_fill64_v1,native_linux_bitmap_copy64_v1)\nfn native_linux_bitmap_zero32_v1(destination:mutbuf,raw_nbits:u64) -> (u64) effects(write,trap) entry(start)\nblock start(destination:mutbuf,raw_nbits:u64)\n  st_length:usize = buffer.len(destination)\n  st_cap:usize = const() {\"value\":4096}\n  st_valid:bool = compare.le(st_length,st_cap)\n  branch st_valid normalize(destination,raw_nbits) invalid()\nblock normalize(no_destination:mutbuf,no_count:u64)\n  no_mask:u64 = const() {\"value\":4294967295}\n  no_nbits:u64 = bit.and(no_count,no_mask)\n  no_zero:u64 = const() {\"value\":0}\n  no_empty:bool = compare.eq(no_nbits,no_zero)\n  branch no_empty success() bound(no_destination,no_nbits)\nblock bound(bo_destination:mutbuf,bo_count:u64)\n  bo_limit:u64 = const() {\"value\":32768}\n  bo_valid:bool = compare.le(bo_count,bo_limit)\n  branch bo_valid extent(bo_destination,bo_count) invalid()\nblock extent(ex_destination:mutbuf,ex_count:u64)\n  ex_one:u64 = const() {\"value\":1}\n  ex_last:u64 = int.sub.wrap(ex_count,ex_one)\n  ex_log_word:u64 = const() {\"value\":5}\n  ex_last_word:u64 = int.shr.checked(ex_last,ex_log_word)\n  ex_words:u64 = int.add.wrap(ex_last_word,ex_one)\n  ex_log_bytes:u64 = const() {\"value\":2}\n  ex_required:u64 = int.shl.checked(ex_words,ex_log_bytes)\n  ex_length:usize = buffer.len(ex_destination)\n  ex_length64:u64 = int.cast(ex_length) {\"mode\":\"wrap\"}\n  ex_enough:bool = compare.ge(ex_length64,ex_required)\n  branch ex_enough initialize(ex_destination,ex_required) invalid()\nblock initialize(in_destination:mutbuf,in_required:u64)\n  in_zero:usize = const() {\"value\":0}\n  in_limit:usize = int.cast(in_required) {\"mode\":\"wrap\"}\n  in_one:usize = const() {\"value\":1}\n  in_value:u8 = const() {\"value\":0}\n  jump write(in_destination,in_zero,in_limit,in_one,in_value)\nblock write(wr_destination:mutbuf,wr_at:usize,wr_limit:usize,wr_one:usize,wr_value:u8)\n  _ = buffer.store(wr_destination,wr_at,wr_value)\n  wr_next:usize = int.add.wrap(wr_at,wr_one)\n  wr_more:bool = compare.lt(wr_next,wr_limit)\n  branch wr_more write(wr_destination,wr_next,wr_limit,wr_one,wr_value) success()\nblock success()\n  success_status:u64 = const() {\"value\":0}\n  ret(success_status)\nblock invalid()\n  invalid_errno:u64 = const() {\"value\":18446744073709551594}\n  ret(invalid_errno)\nend\nfn native_linux_bitmap_fill32_v1(destination:mutbuf,raw_nbits:u64) -> (u64) effects(write,trap) entry(start)\nblock start(destination:mutbuf,raw_nbits:u64)\n  st_length:usize = buffer.len(destination)\n  st_cap:usize = const() {\"value\":4096}\n  st_valid:bool = compare.le(st_length,st_cap)\n  branch st_valid normalize(destination,raw_nbits) invalid()\nblock normalize(no_destination:mutbuf,no_count:u64)\n  no_mask:u64 = const() {\"value\":4294967295}\n  no_nbits:u64 = bit.and(no_count,no_mask)\n  no_zero:u64 = const() {\"value\":0}\n  no_empty:bool = compare.eq(no_nbits,no_zero)\n  branch no_empty success() bound(no_destination,no_nbits)\nblock bound(bo_destination:mutbuf,bo_count:u64)\n  bo_limit:u64 = const() {\"value\":32768}\n  bo_valid:bool = compare.le(bo_count,bo_limit)\n  branch bo_valid extent(bo_destination,bo_count) invalid()\nblock extent(ex_destination:mutbuf,ex_count:u64)\n  ex_one:u64 = const() {\"value\":1}\n  ex_last:u64 = int.sub.wrap(ex_count,ex_one)\n  ex_log_word:u64 = const() {\"value\":5}\n  ex_last_word:u64 = int.shr.checked(ex_last,ex_log_word)\n  ex_words:u64 = int.add.wrap(ex_last_word,ex_one)\n  ex_log_bytes:u64 = const() {\"value\":2}\n  ex_required:u64 = int.shl.checked(ex_words,ex_log_bytes)\n  ex_length:usize = buffer.len(ex_destination)\n  ex_length64:u64 = int.cast(ex_length) {\"mode\":\"wrap\"}\n  ex_enough:bool = compare.ge(ex_length64,ex_required)\n  branch ex_enough initialize(ex_destination,ex_required) invalid()\nblock initialize(in_destination:mutbuf,in_required:u64)\n  in_zero:usize = const() {\"value\":0}\n  in_limit:usize = int.cast(in_required) {\"mode\":\"wrap\"}\n  in_one:usize = const() {\"value\":1}\n  in_value:u8 = const() {\"value\":255}\n  jump write(in_destination,in_zero,in_limit,in_one,in_value)\nblock write(wr_destination:mutbuf,wr_at:usize,wr_limit:usize,wr_one:usize,wr_value:u8)\n  _ = buffer.store(wr_destination,wr_at,wr_value)\n  wr_next:usize = int.add.wrap(wr_at,wr_one)\n  wr_more:bool = compare.lt(wr_next,wr_limit)\n  branch wr_more write(wr_destination,wr_next,wr_limit,wr_one,wr_value) success()\nblock success()\n  success_status:u64 = const() {\"value\":0}\n  ret(success_status)\nblock invalid()\n  invalid_errno:u64 = const() {\"value\":18446744073709551594}\n  ret(invalid_errno)\nend\nfn native_linux_bitmap_copy32_v1(captured:readbuf,destination:mutbuf,raw_nbits:u64) -> (u64) effects(read,write,trap) entry(start)\nblock start(captured:readbuf,destination:mutbuf,raw_nbits:u64)\n  st_length:usize = buffer.len(destination)\n  st_cap:usize = const() {\"value\":4096}\n  st_valid:bool = compare.le(st_length,st_cap)\n  branch st_valid capture_source(captured,destination,raw_nbits) invalid()\nblock capture_source(cp_source:readbuf,cp_destination:mutbuf,cp_count:u64)\n  cp_length:usize = buffer.len(cp_source)\n  cp_cap:usize = const() {\"value\":4096}\n  cp_valid:bool = compare.le(cp_length,cp_cap)\n  branch cp_valid normalize(cp_source,cp_destination,cp_count) invalid()\nblock normalize(no_source:readbuf,no_destination:mutbuf,no_count:u64)\n  no_mask:u64 = const() {\"value\":4294967295}\n  no_nbits:u64 = bit.and(no_count,no_mask)\n  no_zero:u64 = const() {\"value\":0}\n  no_empty:bool = compare.eq(no_nbits,no_zero)\n  branch no_empty success() bound(no_source,no_destination,no_nbits)\nblock bound(bo_source:readbuf,bo_destination:mutbuf,bo_count:u64)\n  bo_limit:u64 = const() {\"value\":32768}\n  bo_valid:bool = compare.le(bo_count,bo_limit)\n  branch bo_valid extent(bo_source,bo_destination,bo_count) invalid()\nblock extent(ex_source:readbuf,ex_destination:mutbuf,ex_count:u64)\n  ex_one:u64 = const() {\"value\":1}\n  ex_last:u64 = int.sub.wrap(ex_count,ex_one)\n  ex_log_word:u64 = const() {\"value\":5}\n  ex_last_word:u64 = int.shr.checked(ex_last,ex_log_word)\n  ex_words:u64 = int.add.wrap(ex_last_word,ex_one)\n  ex_log_bytes:u64 = const() {\"value\":2}\n  ex_required:u64 = int.shl.checked(ex_words,ex_log_bytes)\n  ex_length:usize = buffer.len(ex_destination)\n  ex_length64:u64 = int.cast(ex_length) {\"mode\":\"wrap\"}\n  ex_enough:bool = compare.ge(ex_length64,ex_required)\n  branch ex_enough source_extent(ex_source,ex_destination,ex_required) invalid()\nblock source_extent(se_source:readbuf,se_destination:mutbuf,se_required:u64)\n  se_length:usize = buffer.len(se_source)\n  se_length64:u64 = int.cast(se_length) {\"mode\":\"wrap\"}\n  se_enough:bool = compare.ge(se_length64,se_required)\n  branch se_enough initialize(se_source,se_destination,se_required) invalid()\nblock initialize(in_source:readbuf,in_destination:mutbuf,in_required:u64)\n  in_zero:usize = const() {\"value\":0}\n  in_limit:usize = int.cast(in_required) {\"mode\":\"wrap\"}\n  in_one:usize = const() {\"value\":1}\n  jump copy(in_source,in_destination,in_zero,in_limit,in_one)\nblock copy(co_source:readbuf,co_destination:mutbuf,co_at:usize,co_limit:usize,co_one:usize)\n  co_value:u8 = buffer.load(co_source,co_at)\n  _ = buffer.store(co_destination,co_at,co_value)\n  co_next:usize = int.add.wrap(co_at,co_one)\n  co_more:bool = compare.lt(co_next,co_limit)\n  branch co_more copy(co_source,co_destination,co_next,co_limit,co_one) success()\nblock success()\n  success_status:u64 = const() {\"value\":0}\n  ret(success_status)\nblock invalid()\n  invalid_errno:u64 = const() {\"value\":18446744073709551594}\n  ret(invalid_errno)\nend\nfn native_linux_bitmap_zero64_v1(destination:mutbuf,raw_nbits:u64) -> (u64) effects(write,trap) entry(start)\nblock start(destination:mutbuf,raw_nbits:u64)\n  st_length:usize = buffer.len(destination)\n  st_cap:usize = const() {\"value\":4096}\n  st_valid:bool = compare.le(st_length,st_cap)\n  branch st_valid normalize(destination,raw_nbits) invalid()\nblock normalize(no_destination:mutbuf,no_count:u64)\n  no_mask:u64 = const() {\"value\":4294967295}\n  no_nbits:u64 = bit.and(no_count,no_mask)\n  no_zero:u64 = const() {\"value\":0}\n  no_empty:bool = compare.eq(no_nbits,no_zero)\n  branch no_empty success() bound(no_destination,no_nbits)\nblock bound(bo_destination:mutbuf,bo_count:u64)\n  bo_limit:u64 = const() {\"value\":32768}\n  bo_valid:bool = compare.le(bo_count,bo_limit)\n  branch bo_valid extent(bo_destination,bo_count) invalid()\nblock extent(ex_destination:mutbuf,ex_count:u64)\n  ex_one:u64 = const() {\"value\":1}\n  ex_last:u64 = int.sub.wrap(ex_count,ex_one)\n  ex_log_word:u64 = const() {\"value\":6}\n  ex_last_word:u64 = int.shr.checked(ex_last,ex_log_word)\n  ex_words:u64 = int.add.wrap(ex_last_word,ex_one)\n  ex_log_bytes:u64 = const() {\"value\":3}\n  ex_required:u64 = int.shl.checked(ex_words,ex_log_bytes)\n  ex_length:usize = buffer.len(ex_destination)\n  ex_length64:u64 = int.cast(ex_length) {\"mode\":\"wrap\"}\n  ex_enough:bool = compare.ge(ex_length64,ex_required)\n  branch ex_enough initialize(ex_destination,ex_required) invalid()\nblock initialize(in_destination:mutbuf,in_required:u64)\n  in_zero:usize = const() {\"value\":0}\n  in_limit:usize = int.cast(in_required) {\"mode\":\"wrap\"}\n  in_one:usize = const() {\"value\":1}\n  in_value:u8 = const() {\"value\":0}\n  jump write(in_destination,in_zero,in_limit,in_one,in_value)\nblock write(wr_destination:mutbuf,wr_at:usize,wr_limit:usize,wr_one:usize,wr_value:u8)\n  _ = buffer.store(wr_destination,wr_at,wr_value)\n  wr_next:usize = int.add.wrap(wr_at,wr_one)\n  wr_more:bool = compare.lt(wr_next,wr_limit)\n  branch wr_more write(wr_destination,wr_next,wr_limit,wr_one,wr_value) success()\nblock success()\n  success_status:u64 = const() {\"value\":0}\n  ret(success_status)\nblock invalid()\n  invalid_errno:u64 = const() {\"value\":18446744073709551594}\n  ret(invalid_errno)\nend\nfn native_linux_bitmap_fill64_v1(destination:mutbuf,raw_nbits:u64) -> (u64) effects(write,trap) entry(start)\nblock start(destination:mutbuf,raw_nbits:u64)\n  st_length:usize = buffer.len(destination)\n  st_cap:usize = const() {\"value\":4096}\n  st_valid:bool = compare.le(st_length,st_cap)\n  branch st_valid normalize(destination,raw_nbits) invalid()\nblock normalize(no_destination:mutbuf,no_count:u64)\n  no_mask:u64 = const() {\"value\":4294967295}\n  no_nbits:u64 = bit.and(no_count,no_mask)\n  no_zero:u64 = const() {\"value\":0}\n  no_empty:bool = compare.eq(no_nbits,no_zero)\n  branch no_empty success() bound(no_destination,no_nbits)\nblock bound(bo_destination:mutbuf,bo_count:u64)\n  bo_limit:u64 = const() {\"value\":32768}\n  bo_valid:bool = compare.le(bo_count,bo_limit)\n  branch bo_valid extent(bo_destination,bo_count) invalid()\nblock extent(ex_destination:mutbuf,ex_count:u64)\n  ex_one:u64 = const() {\"value\":1}\n  ex_last:u64 = int.sub.wrap(ex_count,ex_one)\n  ex_log_word:u64 = const() {\"value\":6}\n  ex_last_word:u64 = int.shr.checked(ex_last,ex_log_word)\n  ex_words:u64 = int.add.wrap(ex_last_word,ex_one)\n  ex_log_bytes:u64 = const() {\"value\":3}\n  ex_required:u64 = int.shl.checked(ex_words,ex_log_bytes)\n  ex_length:usize = buffer.len(ex_destination)\n  ex_length64:u64 = int.cast(ex_length) {\"mode\":\"wrap\"}\n  ex_enough:bool = compare.ge(ex_length64,ex_required)\n  branch ex_enough initialize(ex_destination,ex_required) invalid()\nblock initialize(in_destination:mutbuf,in_required:u64)\n  in_zero:usize = const() {\"value\":0}\n  in_limit:usize = int.cast(in_required) {\"mode\":\"wrap\"}\n  in_one:usize = const() {\"value\":1}\n  in_value:u8 = const() {\"value\":255}\n  jump write(in_destination,in_zero,in_limit,in_one,in_value)\nblock write(wr_destination:mutbuf,wr_at:usize,wr_limit:usize,wr_one:usize,wr_value:u8)\n  _ = buffer.store(wr_destination,wr_at,wr_value)\n  wr_next:usize = int.add.wrap(wr_at,wr_one)\n  wr_more:bool = compare.lt(wr_next,wr_limit)\n  branch wr_more write(wr_destination,wr_next,wr_limit,wr_one,wr_value) success()\nblock success()\n  success_status:u64 = const() {\"value\":0}\n  ret(success_status)\nblock invalid()\n  invalid_errno:u64 = const() {\"value\":18446744073709551594}\n  ret(invalid_errno)\nend\nfn native_linux_bitmap_copy64_v1(captured:readbuf,destination:mutbuf,raw_nbits:u64) -> (u64) effects(read,write,trap) entry(start)\nblock start(captured:readbuf,destination:mutbuf,raw_nbits:u64)\n  st_length:usize = buffer.len(destination)\n  st_cap:usize = const() {\"value\":4096}\n  st_valid:bool = compare.le(st_length,st_cap)\n  branch st_valid capture_source(captured,destination,raw_nbits) invalid()\nblock capture_source(cp_source:readbuf,cp_destination:mutbuf,cp_count:u64)\n  cp_length:usize = buffer.len(cp_source)\n  cp_cap:usize = const() {\"value\":4096}\n  cp_valid:bool = compare.le(cp_length,cp_cap)\n  branch cp_valid normalize(cp_source,cp_destination,cp_count) invalid()\nblock normalize(no_source:readbuf,no_destination:mutbuf,no_count:u64)\n  no_mask:u64 = const() {\"value\":4294967295}\n  no_nbits:u64 = bit.and(no_count,no_mask)\n  no_zero:u64 = const() {\"value\":0}\n  no_empty:bool = compare.eq(no_nbits,no_zero)\n  branch no_empty success() bound(no_source,no_destination,no_nbits)\nblock bound(bo_source:readbuf,bo_destination:mutbuf,bo_count:u64)\n  bo_limit:u64 = const() {\"value\":32768}\n  bo_valid:bool = compare.le(bo_count,bo_limit)\n  branch bo_valid extent(bo_source,bo_destination,bo_count) invalid()\nblock extent(ex_source:readbuf,ex_destination:mutbuf,ex_count:u64)\n  ex_one:u64 = const() {\"value\":1}\n  ex_last:u64 = int.sub.wrap(ex_count,ex_one)\n  ex_log_word:u64 = const() {\"value\":6}\n  ex_last_word:u64 = int.shr.checked(ex_last,ex_log_word)\n  ex_words:u64 = int.add.wrap(ex_last_word,ex_one)\n  ex_log_bytes:u64 = const() {\"value\":3}\n  ex_required:u64 = int.shl.checked(ex_words,ex_log_bytes)\n  ex_length:usize = buffer.len(ex_destination)\n  ex_length64:u64 = int.cast(ex_length) {\"mode\":\"wrap\"}\n  ex_enough:bool = compare.ge(ex_length64,ex_required)\n  branch ex_enough source_extent(ex_source,ex_destination,ex_required) invalid()\nblock source_extent(se_source:readbuf,se_destination:mutbuf,se_required:u64)\n  se_length:usize = buffer.len(se_source)\n  se_length64:u64 = int.cast(se_length) {\"mode\":\"wrap\"}\n  se_enough:bool = compare.ge(se_length64,se_required)\n  branch se_enough initialize(se_source,se_destination,se_required) invalid()\nblock initialize(in_source:readbuf,in_destination:mutbuf,in_required:u64)\n  in_zero:usize = const() {\"value\":0}\n  in_limit:usize = int.cast(in_required) {\"mode\":\"wrap\"}\n  in_one:usize = const() {\"value\":1}\n  jump copy(in_source,in_destination,in_zero,in_limit,in_one)\nblock copy(co_source:readbuf,co_destination:mutbuf,co_at:usize,co_limit:usize,co_one:usize)\n  co_value:u8 = buffer.load(co_source,co_at)\n  _ = buffer.store(co_destination,co_at,co_value)\n  co_next:usize = int.add.wrap(co_at,co_one)\n  co_more:bool = compare.lt(co_next,co_limit)\n  branch co_more copy(co_source,co_destination,co_next,co_limit,co_one) success()\nblock success()\n  success_status:u64 = const() {\"value\":0}\n  ret(success_status)\nblock invalid()\n  invalid_errno:u64 = const() {\"value\":18446744073709551594}\n  ret(invalid_errno)\nend\n"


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
    require(active is None and tuple(functions) == EXPORTS, "exact six-function scope")
    counts = {"functions": len(functions),
              "blocks": sum(line.startswith("block ") for line in text.splitlines()),
              "instructions": sum(line.startswith("  ") for line in text.splitlines())}
    require(counts == {"functions": 6, "blocks": 52, "instructions": 232},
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
