#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Deterministic bounded Linux bitmap complement HIA and ABI author; no machine execution."""
import argparse
import hashlib
import json
import re
import stat
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = "src/linux_bitmap_complement_v1.hepta"
ABI = "compatibility/native-linux-bitmap-complement-v1-abi.json"
LINUX_LOCK = "compatibility/native-linux-bitmap-complement-v1-linux-source-lock.json"
EXPORTS = ("native_linux_bitmap_complement32_v1","native_linux_bitmap_complement64_v1",)
CORE_PATHS = (
    "src/linux_bitmap_complement_v1.hepta",
    "compatibility/native-linux-bitmap-complement-v1-abi.json",
    "compatibility/native-linux-bitmap-complement-v1-linux-source-lock.json",
    "tools/author_linux_bitmap_complement_v1.py",
    "tests/linux_bitmap_complement_v1_reference.py",
    "tests/linux_bitmap_complement_v1_cases.py",
    "tests/linux_bitmap_complement_v1_text.py",
    "tests/test_linux_bitmap_complement_v1.py",
    "docs/native-linux-bitmap-complement-v1.md",
    "tests/fixtures/linux_bitmap_complement_v1/hia-whole-inverse.json",
    "tests/fixtures/linux_bitmap_complement_v1/reference-whole-inverse.json",
    "tests/fixtures/linux_bitmap_complement_v1/cases-whole-inverse.json",
    "tests/fixtures/linux_bitmap_complement_v1/typed-whole-inverse.json",
    "tests/fixtures/linux_bitmap_complement_v1/author-whole-inverse.json",
    "tests/fixtures/linux_bitmap_complement_v1/controls-whole-inverse.json",
    "tests/fixtures/linux_bitmap_complement_v1/abi-whole-inverse.json",
    "tests/fixtures/linux_bitmap_complement_v1/lock-whole-inverse.json",
    "tests/fixtures/linux_bitmap_complement_v1/doc-whole-inverse.json",
)

PINS = json.loads(r'''[
  {
    "path": "tests/linux_reference/bitmap_complement_locked/include/linux/bitmap.h",
    "bytes": 31839,
    "sha256": "394f0003abc46eae306b4eaacf1467aaa5afed74618b2585945a5848f822d38f",
    "git_blob": "7df1573a409c3c4959d119c337672965e27d5102",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_complement_locked/include/linux/align.h",
    "bytes": 139,
    "sha256": "4da2b94e368dab1745dc81e83bd29f580c6620e4f3fa19c871a77b10c31bee36",
    "git_blob": "55debf105a5d610c592e5c53a4153018ea1ae2c6",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_complement_locked/include/vdso/align.h",
    "bytes": 551,
    "sha256": "8e7ce9486c193d4a46395d4f14d56c01a0f9e06e95fd4d5bdd9b35a236d98ff8",
    "git_blob": "02dd8626b5c5aa59d2ee0b15799b6e9adb343f65",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_complement_locked/include/vdso/const.h",
    "bytes": 196,
    "sha256": "063bec23979bceeb3207d1778776bd86eb44d0f5dd6e30b2b4c39cedc2e32490",
    "git_blob": "94b385ad438d3c0e1f120c89a9147cdbac1166b3",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_complement_locked/include/uapi/linux/const.h",
    "bytes": 2185,
    "sha256": "806c87c44e0a1a267b996c669ef36faeec94fee46bc4513f0d332d2169718855",
    "git_blob": "565f309b9df8b158b8c5f91ccec25b55e957480d",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_complement_locked/include/linux/const.h",
    "bytes": 100,
    "sha256": "17aaf8663019f1988881952a031fa12aefa9127af9ea1d546202af632b2f0adf",
    "git_blob": "81b8aae5a8559c9fabf0665c48d8e8659db4f239",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_complement_locked/include/asm-generic/bitsperlong.h",
    "bytes": 1466,
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b",
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_complement_locked/arch/x86/include/uapi/asm/bitsperlong.h",
    "bytes": 321,
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43",
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_complement_locked/include/uapi/asm-generic/bitsperlong.h",
    "bytes": 1107,
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6",
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_complement_locked/include/linux/bits.h",
    "bytes": 2901,
    "sha256": "6a9733a90bf9287535cbe4b5da6362d7107c1fc505bf2b24186ac3c7f514a77c",
    "git_blob": "b7509f15718e620d5508040e84c456c9ce96618f",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_complement_locked/include/linux/bitops.h",
    "bytes": 10494,
    "sha256": "fdee528a2e2a17a568d305dd40cfa6f1bea510e155a0ed32df53bfda47a45209",
    "git_blob": "657eab2725ceff50516fd807458620c5ea5a1b86",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_complement_locked/include/linux/string.h",
    "bytes": 19201,
    "sha256": "4dbc380b35f81d4e3992abae48fbb23b4f392fd28f633d0d96114be166d5dfd5",
    "git_blob": "5702daca4326b7ebbfcecf6a84f710fe75ef8542",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_complement_locked/lib/string.c",
    "bytes": 18566,
    "sha256": "708fd782a7c09e0b04b2eafa87007004ffb81283e0ac37941f59738a9288f497",
    "git_blob": "a3778d5aab4afd2a1f1449ef8984ee6e33d8d56c",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_complement_locked/include/linux/types.h",
    "bytes": 7039,
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6",
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_complement_locked/include/asm-generic/int-ll64.h",
    "bytes": 863,
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a",
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_complement_locked/include/uapi/asm-generic/int-ll64.h",
    "bytes": 879,
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc",
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_complement_locked/include/uapi/asm-generic/types.h",
    "bytes": 248,
    "sha256": "e768a8355242ccf2c18e629ff7cebd9cbeda19e7f6823e16f163efa02ce29d35",
    "git_blob": "7ad4dd01b8bf06ea32de159e04ab96bf2396dec0",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_complement_locked/include/uapi/linux/types.h",
    "bytes": 2035,
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd",
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_complement_locked/include/linux/errno.h",
    "bytes": 1481,
    "sha256": "e49469284a3014e6cbca27f852a75e4e540818d38b33edff7eb2c4fe8dd268c6",
    "git_blob": "8b0c754bab02562b28ac7e7a539c7652764cdbb7",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_complement_locked/include/uapi/linux/errno.h",
    "bytes": 23,
    "sha256": "a47fb2f49bce0546a1e88805cec954338abb1b2ac87de042166e8e3a74b23261",
    "git_blob": "70f2bd34e3354bc551ae6d0481f752c642ad6a40",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_complement_locked/include/uapi/asm-generic/errno-base.h",
    "bytes": 1612,
    "sha256": "2c148e92b8318deeb767fabd60822113e575ee664ff09a1873aed8f7a495793c",
    "git_blob": "9653140bff92dd2ee5a261a66dfe6c5687c3e956",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_complement_locked/include/uapi/asm-generic/errno.h",
    "bytes": 5826,
    "sha256": "66a5ad60566fdd62e41701bcfc42bfeca5e5696ad1d47d78981575e0c51622be",
    "git_blob": "bd78e69e0a43f190dffb9870e9cc68d5391f2b8d",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_complement_locked/lib/bitmap.c",
    "bytes": 27989,
    "sha256": "6d4ec405b29e5392f5bbbc5d2314f2dd4e9a68c7aede1d0cbd6e1ed60882fa56",
    "git_blob": "ed685127a1073b175f8a15352b59749b790dd8d4",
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
    "path": "tests/fixtures/linux_bitmap_complement_v1/hia-parent.hepta.txt",
    "bytes": 15021,
    "sha256": "2b8645ec9e81c7fdcc7d8ce6565be30908b286651e8b7e119b7d2655d5d198d6",
    "git_blob": "959e087657b6491a0e7150882a1cbdebf71d5f8d",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_complement_v1/reference-parent.py.txt",
    "bytes": 2622,
    "sha256": "3bf074c00e70ab45a6793a7a6e9c10d2938cb0b702a9192ef62573f41dd5dc0d",
    "git_blob": "efd1d948ac7859b844b2c38f49a0d4ffc07b108c",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_complement_v1/cases-parent.py.txt",
    "bytes": 2290,
    "sha256": "148f6e64c3324af7dd49d9719c0d73599666eb9c9e106184583458041d6e8a92",
    "git_blob": "a8da746bdcfefbdd34927f6990f6cc292f6412a9",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_complement_v1/typed-parent.py.txt",
    "bytes": 17807,
    "sha256": "401c2049cfe9f8e40738464b2f1e68afcf82352c73210ac9b15b32ecfdd4ccd6",
    "git_blob": "dc7baba4645a73f4ca7b1292e07851a93d247920",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_complement_v1/author-parent.py.txt",
    "bytes": 50798,
    "sha256": "015421f02d8735325b870bcb955cba7c5117722f8ad8ef203949929ef1d2f1bf",
    "git_blob": "c54112699d072527c0ecd666cce18cb3e05406b6",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_complement_v1/controls-parent.py.txt",
    "bytes": 60523,
    "sha256": "9ea57fc0411ac0162a09be2eaefcc294fafea555cee1319f2235ce5981ef6f87",
    "git_blob": "5641104b77e05583f4c5221f62319a8420e68ba9",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_complement_v1/abi-parent.json.txt",
    "bytes": 7456,
    "sha256": "e8d8e0d1da5114617b6933f3fdd850bab23eaf65576979896defb62e81f29109",
    "git_blob": "899b65f3a784cf390933b8a623b82dc4a083b1f1",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_complement_v1/lock-parent.json.txt",
    "bytes": 12608,
    "sha256": "789d5781e1e731b5f8a7c6089e0fd364a935264b4d4609f70da92f6ac29e49fd",
    "git_blob": "49ee0d6eac76d94ee62b4ef27b4f6bc51db06bf2",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_complement_v1/doc-parent.md.txt",
    "bytes": 7104,
    "sha256": "cd6c8befe2ff9389c9a239d957d3aee9cd48a44d0e4235f6d48e0000bbe3e597",
    "git_blob": "d1dcb3a51fcf761b0fae21cbc92b59733734a54b",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_complement_v1/literal-goldens.py.txt",
    "bytes": 168291,
    "sha256": "b4ab0d5c26e02a822b682f6c85afb3b01f697f8ca27115ce4cf5603bc62a066c",
    "git_blob": "444e1b65c1e33bd763cc7da7982f92c7d86e4e81",
    "mode": 420
  }
]''')
LINUX_LOCK_BYTES = "{\n  \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n  \"definitions\": [\n    {\n      \"bytes\": 185,\n      \"first_line\": 74,\n      \"git_blob\": \"52a9625f69ab88a2c9da30afaa6b4c7977a0d911\",\n      \"mode\": 420,\n      \"sha256\": \"1c4bfd1c8d062ff81c3905a1dd66ddcc67fb2b2f9422e8e543d7bd0dd8c94cbe\",\n      \"text\": \"void __bitmap_complement(unsigned long *dst, const unsigned long *src, unsigned int bits)\\n{\\n\\tunsigned int k, lim = BITS_TO_LONGS(bits);\\n\\tfor (k = 0; k < lim; ++k)\\n\\t\\tdst[k] = ~src[k];\\n}\\n\",\n      \"upstream_path\": \"lib/bitmap.c\"\n    },\n    {\n      \"bytes\": 211,\n      \"first_line\": 393,\n      \"git_blob\": \"f6e3ee5222206491fb45a36c42c6219511846e26\",\n      \"mode\": 420,\n      \"sha256\": \"7e638997013520441c09abcc7874811b663d74519add334681e85c117b5ba1ce\",\n      \"text\": \"static __always_inline\\nvoid bitmap_complement(unsigned long *dst, const unsigned long *src, unsigned int nbits)\\n{\\n\\tif (small_const_nbits(nbits))\\n\\t\\t*dst = ~(*src);\\n\\telse\\n\\t\\t__bitmap_complement(dst, src, nbits);\\n}\\n\",\n      \"upstream_path\": \"include/linux/bitmap.h\"\n    },\n    {\n      \"bytes\": 96,\n      \"first_line\": 159,\n      \"git_blob\": \"17d32f4ecb91822c605345159740cf6d19bb569f\",\n      \"mode\": 420,\n      \"sha256\": \"91e65d35c451524656e4ae0ce23a9afdd58bce2789c94a8e2e79410cbbefc41e\",\n      \"text\": \"void __bitmap_complement(unsigned long *dst, const unsigned long *src,\\n\\t\\t\\t unsigned int nbits);\\n\",\n      \"upstream_path\": \"include/linux/bitmap.h\"\n    },\n    {\n      \"bytes\": 73,\n      \"first_line\": 11,\n      \"git_blob\": \"fc76272c276d9e3b4cca6edd5715841f346a37ce\",\n      \"mode\": 420,\n      \"sha256\": \"1ea243f410bc0597ec692f54b3554c7da69153ce373fe8d70c7902502ae9c16d\",\n      \"text\": \"#define BITS_TO_LONGS(nr)\\t__KERNEL_DIV_ROUND_UP(nr, BITS_PER_TYPE(long))\\n\",\n      \"upstream_path\": \"include/linux/bitops.h\"\n    },\n    {\n      \"bytes\": 84,\n      \"first_line\": 12,\n      \"git_blob\": \"53c8de7621ae7e87fd84222d91bb2ccbd71ae7fb\",\n      \"mode\": 420,\n      \"sha256\": \"faa1bd46d03b67f2f0f9e95b7e291a807afa83abdfb10fd54ce8937b1b3636b7\",\n      \"text\": \"#define BITS_PER_BYTE\\t\\t8\\n#define BITS_PER_TYPE(type)\\t(sizeof(type) * BITS_PER_BYTE)\\n\",\n      \"upstream_path\": \"include/linux/bits.h\"\n    },\n    {\n      \"bytes\": 60,\n      \"first_line\": 51,\n      \"git_blob\": \"543265e57a7d842f7944f5581769bf1ad8cefdce\",\n      \"mode\": 420,\n      \"sha256\": \"c0ee4615033348a7a630fdbeb9be51e18a7b5567c69a427eaca7f7b6e8df0b1e\",\n      \"text\": \"#define __KERNEL_DIV_ROUND_UP(n, d) (((n) + (d) - 1) / (d))\\n\",\n      \"upstream_path\": \"include/uapi/linux/const.h\"\n    },\n    {\n      \"bytes\": 109,\n      \"first_line\": 44,\n      \"git_blob\": \"dfff1006c5ef8398a63eb43474c7dd742b6219ea\",\n      \"mode\": 420,\n      \"sha256\": \"7a46d7baeb5b5baa6d6f24dc3ef2785c4514a609e71a95e1884b3c5a002b23ed\",\n      \"text\": \"#define small_const_nbits(nbits) \\\\\\n\\t(__builtin_constant_p(nbits) && (nbits) <= BITS_PER_LONG && (nbits) > 0)\\n\",\n      \"upstream_path\": \"include/asm-generic/bitsperlong.h\"\n    },\n    {\n      \"bytes\": 102,\n      \"first_line\": 8,\n      \"git_blob\": \"df5cc30f3b147c6a87a6c59616580838c380b18c\",\n      \"mode\": 420,\n      \"sha256\": \"97832b73ba41d6a6cfa3a3a570fab328b208f695801d6e216312ea6b1f3d98d6\",\n      \"text\": \"#ifdef CONFIG_64BIT\\n#define BITS_PER_LONG 64\\n#else\\n#define BITS_PER_LONG 32\\n#endif /* CONFIG_64BIT */\\n\",\n      \"upstream_path\": \"include/asm-generic/bitsperlong.h\"\n    },\n    {\n      \"bytes\": 116,\n      \"first_line\": 5,\n      \"git_blob\": \"3a784e4eaea242fc6377c8d62593563736b4b595\",\n      \"mode\": 420,\n      \"sha256\": \"38bd9ed8912aee6b1bd79c538477d31d1e2ee84e854b1f1261ec11fcb7a2a0b5\",\n      \"text\": \"#if defined(__x86_64__) && !defined(__ILP32__)\\n# define __BITS_PER_LONG 64\\n#else\\n# define __BITS_PER_LONG 32\\n#endif\\n\",\n      \"upstream_path\": \"arch/x86/include/uapi/asm/bitsperlong.h\"\n    },\n    {\n      \"bytes\": 58,\n      \"first_line\": 26,\n      \"git_blob\": \"b5966c2e23184c512dbf051c6a2092150369ad02\",\n      \"mode\": 420,\n      \"sha256\": \"85db07b6d1ef00d62b9dbc7a09e06b7981f5d8d78ff2ace3630c979f2b789bf9\",\n      \"text\": \"typedef __signed__ int __s32;\\ntypedef unsigned int __u32;\\n\",\n      \"upstream_path\": \"include/uapi/asm-generic/int-ll64.h\"\n    },\n    {\n      \"bytes\": 76,\n      \"first_line\": 20,\n      \"git_blob\": \"426883272df5bb68585b72323151ba004787918f\",\n      \"mode\": 420,\n      \"sha256\": \"2e2cd6d3afcadc8ceef656a90dea40b8b77eac1fb094ba443dddbc0a1d25e5a7\",\n      \"text\": \"typedef __s32 s32;\\ntypedef __u32 u32;\\ntypedef __s64 s64;\\ntypedef __u64 u64;\\n\",\n      \"upstream_path\": \"include/asm-generic/int-ll64.h\"\n    },\n    {\n      \"bytes\": 42,\n      \"first_line\": 26,\n      \"git_blob\": \"2c5711a2e225ee13df46b874d4384d34ee6c7b3f\",\n      \"mode\": 420,\n      \"sha256\": \"c52371d89f5c699e8366b35f9874a0e84f750453c8234c05e8d3e103add3280b\",\n      \"text\": \"#define\\tEINVAL\\t\\t22\\t/* Invalid argument */\\n\",\n      \"upstream_path\": \"include/uapi/asm-generic/errno-base.h\"\n    }\n  ],\n  \"exact_source_notes\": [\n    \"lib/bitmap.c lines 74-79 complements every full unsigned-long word through BITS_TO_LONGS(bits), without a tail mask.\",\n    \"include/linux/bitmap.h lines 393-400 likewise uses ~(*src) for a small positive compile-time count, otherwise the generic function.\",\n    \"small_const_nbits explicitly excludes zero; normalized zero is a no-access success only after this wrapper's two capture-cap checks.\",\n    \"Both profiles normalize unsigned-int nbits to low32. Nonzero nbits is bounded by 32768 before subtract-one rounding, so all admitted rounding arithmetic is overflow-free.\",\n    \"Read source and write destination are independent stable contiguous allocations of at most 4096 bytes. Generic C overlap/pointer faults/concurrent mutation are outside this explicit captured profile.\",\n    \"All high bits in the final stored word are inverted. Bytes beyond the complete word extent remain unchanged.\"\n  ],\n  \"files\": [\n    {\n      \"bytes\": 31839,\n      \"git_blob\": \"7df1573a409c3c4959d119c337672965e27d5102\",\n      \"local_path\": \"tests/linux_reference/bitmap_complement_locked/include/linux/bitmap.h\",\n      \"mode\": 420,\n      \"sha256\": \"394f0003abc46eae306b4eaacf1467aaa5afed74618b2585945a5848f822d38f\",\n      \"upstream_path\": \"include/linux/bitmap.h\"\n    },\n    {\n      \"bytes\": 139,\n      \"git_blob\": \"55debf105a5d610c592e5c53a4153018ea1ae2c6\",\n      \"local_path\": \"tests/linux_reference/bitmap_complement_locked/include/linux/align.h\",\n      \"mode\": 420,\n      \"sha256\": \"4da2b94e368dab1745dc81e83bd29f580c6620e4f3fa19c871a77b10c31bee36\",\n      \"upstream_path\": \"include/linux/align.h\"\n    },\n    {\n      \"bytes\": 551,\n      \"git_blob\": \"02dd8626b5c5aa59d2ee0b15799b6e9adb343f65\",\n      \"local_path\": \"tests/linux_reference/bitmap_complement_locked/include/vdso/align.h\",\n      \"mode\": 420,\n      \"sha256\": \"8e7ce9486c193d4a46395d4f14d56c01a0f9e06e95fd4d5bdd9b35a236d98ff8\",\n      \"upstream_path\": \"include/vdso/align.h\"\n    },\n    {\n      \"bytes\": 196,\n      \"git_blob\": \"94b385ad438d3c0e1f120c89a9147cdbac1166b3\",\n      \"local_path\": \"tests/linux_reference/bitmap_complement_locked/include/vdso/const.h\",\n      \"mode\": 420,\n      \"sha256\": \"063bec23979bceeb3207d1778776bd86eb44d0f5dd6e30b2b4c39cedc2e32490\",\n      \"upstream_path\": \"include/vdso/const.h\"\n    },\n    {\n      \"bytes\": 2185,\n      \"git_blob\": \"565f309b9df8b158b8c5f91ccec25b55e957480d\",\n      \"local_path\": \"tests/linux_reference/bitmap_complement_locked/include/uapi/linux/const.h\",\n      \"mode\": 420,\n      \"sha256\": \"806c87c44e0a1a267b996c669ef36faeec94fee46bc4513f0d332d2169718855\",\n      \"upstream_path\": \"include/uapi/linux/const.h\"\n    },\n    {\n      \"bytes\": 100,\n      \"git_blob\": \"81b8aae5a8559c9fabf0665c48d8e8659db4f239\",\n      \"local_path\": \"tests/linux_reference/bitmap_complement_locked/include/linux/const.h\",\n      \"mode\": 420,\n      \"sha256\": \"17aaf8663019f1988881952a031fa12aefa9127af9ea1d546202af632b2f0adf\",\n      \"upstream_path\": \"include/linux/const.h\"\n    },\n    {\n      \"bytes\": 1466,\n      \"git_blob\": \"90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0\",\n      \"local_path\": \"tests/linux_reference/bitmap_complement_locked/include/asm-generic/bitsperlong.h\",\n      \"mode\": 420,\n      \"sha256\": \"58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b\",\n      \"upstream_path\": \"include/asm-generic/bitsperlong.h\"\n    },\n    {\n      \"bytes\": 321,\n      \"git_blob\": \"5d72c84588388793d0d54a21b8252c48af3347d6\",\n      \"local_path\": \"tests/linux_reference/bitmap_complement_locked/arch/x86/include/uapi/asm/bitsperlong.h\",\n      \"mode\": 420,\n      \"sha256\": \"8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43\",\n      \"upstream_path\": \"arch/x86/include/uapi/asm/bitsperlong.h\"\n    },\n    {\n      \"bytes\": 1107,\n      \"git_blob\": \"fadb3f857f2855db40dca88333d977e6a51b4c11\",\n      \"local_path\": \"tests/linux_reference/bitmap_complement_locked/include/uapi/asm-generic/bitsperlong.h\",\n      \"mode\": 420,\n      \"sha256\": \"fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6\",\n      \"upstream_path\": \"include/uapi/asm-generic/bitsperlong.h\"\n    },\n    {\n      \"bytes\": 2901,\n      \"git_blob\": \"b7509f15718e620d5508040e84c456c9ce96618f\",\n      \"local_path\": \"tests/linux_reference/bitmap_complement_locked/include/linux/bits.h\",\n      \"mode\": 420,\n      \"sha256\": \"6a9733a90bf9287535cbe4b5da6362d7107c1fc505bf2b24186ac3c7f514a77c\",\n      \"upstream_path\": \"include/linux/bits.h\"\n    },\n    {\n      \"bytes\": 10494,\n      \"git_blob\": \"657eab2725ceff50516fd807458620c5ea5a1b86\",\n      \"local_path\": \"tests/linux_reference/bitmap_complement_locked/include/linux/bitops.h\",\n      \"mode\": 420,\n      \"sha256\": \"fdee528a2e2a17a568d305dd40cfa6f1bea510e155a0ed32df53bfda47a45209\",\n      \"upstream_path\": \"include/linux/bitops.h\"\n    },\n    {\n      \"bytes\": 19201,\n      \"git_blob\": \"5702daca4326b7ebbfcecf6a84f710fe75ef8542\",\n      \"local_path\": \"tests/linux_reference/bitmap_complement_locked/include/linux/string.h\",\n      \"mode\": 420,\n      \"sha256\": \"4dbc380b35f81d4e3992abae48fbb23b4f392fd28f633d0d96114be166d5dfd5\",\n      \"upstream_path\": \"include/linux/string.h\"\n    },\n    {\n      \"bytes\": 18566,\n      \"git_blob\": \"a3778d5aab4afd2a1f1449ef8984ee6e33d8d56c\",\n      \"local_path\": \"tests/linux_reference/bitmap_complement_locked/lib/string.c\",\n      \"mode\": 420,\n      \"sha256\": \"708fd782a7c09e0b04b2eafa87007004ffb81283e0ac37941f59738a9288f497\",\n      \"upstream_path\": \"lib/string.c\"\n    },\n    {\n      \"bytes\": 7039,\n      \"git_blob\": \"53e0adca4b9fb516e5b7bbcaadeced855fa567b2\",\n      \"local_path\": \"tests/linux_reference/bitmap_complement_locked/include/linux/types.h\",\n      \"mode\": 420,\n      \"sha256\": \"d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6\",\n      \"upstream_path\": \"include/linux/types.h\"\n    },\n    {\n      \"bytes\": 863,\n      \"git_blob\": \"a248545f1e18ca3919a3971fa2df23ec09194807\",\n      \"local_path\": \"tests/linux_reference/bitmap_complement_locked/include/asm-generic/int-ll64.h\",\n      \"mode\": 420,\n      \"sha256\": \"6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a\",\n      \"upstream_path\": \"include/asm-generic/int-ll64.h\"\n    },\n    {\n      \"bytes\": 879,\n      \"git_blob\": \"1ed06964257c384b9a8cb0df90a650d043f8f232\",\n      \"local_path\": \"tests/linux_reference/bitmap_complement_locked/include/uapi/asm-generic/int-ll64.h\",\n      \"mode\": 420,\n      \"sha256\": \"faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc\",\n      \"upstream_path\": \"include/uapi/asm-generic/int-ll64.h\"\n    },\n    {\n      \"bytes\": 248,\n      \"git_blob\": \"7ad4dd01b8bf06ea32de159e04ab96bf2396dec0\",\n      \"local_path\": \"tests/linux_reference/bitmap_complement_locked/include/uapi/asm-generic/types.h\",\n      \"mode\": 420,\n      \"sha256\": \"e768a8355242ccf2c18e629ff7cebd9cbeda19e7f6823e16f163efa02ce29d35\",\n      \"upstream_path\": \"include/uapi/asm-generic/types.h\"\n    },\n    {\n      \"bytes\": 2035,\n      \"git_blob\": \"48b933938877d95d6c2a412ed2d7b2e62ace2797\",\n      \"local_path\": \"tests/linux_reference/bitmap_complement_locked/include/uapi/linux/types.h\",\n      \"mode\": 420,\n      \"sha256\": \"f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd\",\n      \"upstream_path\": \"include/uapi/linux/types.h\"\n    },\n    {\n      \"bytes\": 1481,\n      \"git_blob\": \"8b0c754bab02562b28ac7e7a539c7652764cdbb7\",\n      \"local_path\": \"tests/linux_reference/bitmap_complement_locked/include/linux/errno.h\",\n      \"mode\": 420,\n      \"sha256\": \"e49469284a3014e6cbca27f852a75e4e540818d38b33edff7eb2c4fe8dd268c6\",\n      \"upstream_path\": \"include/linux/errno.h\"\n    },\n    {\n      \"bytes\": 23,\n      \"git_blob\": \"70f2bd34e3354bc551ae6d0481f752c642ad6a40\",\n      \"local_path\": \"tests/linux_reference/bitmap_complement_locked/include/uapi/linux/errno.h\",\n      \"mode\": 420,\n      \"sha256\": \"a47fb2f49bce0546a1e88805cec954338abb1b2ac87de042166e8e3a74b23261\",\n      \"upstream_path\": \"include/uapi/linux/errno.h\"\n    },\n    {\n      \"bytes\": 1612,\n      \"git_blob\": \"9653140bff92dd2ee5a261a66dfe6c5687c3e956\",\n      \"local_path\": \"tests/linux_reference/bitmap_complement_locked/include/uapi/asm-generic/errno-base.h\",\n      \"mode\": 420,\n      \"sha256\": \"2c148e92b8318deeb767fabd60822113e575ee664ff09a1873aed8f7a495793c\",\n      \"upstream_path\": \"include/uapi/asm-generic/errno-base.h\"\n    },\n    {\n      \"bytes\": 5826,\n      \"git_blob\": \"bd78e69e0a43f190dffb9870e9cc68d5391f2b8d\",\n      \"local_path\": \"tests/linux_reference/bitmap_complement_locked/include/uapi/asm-generic/errno.h\",\n      \"mode\": 420,\n      \"sha256\": \"66a5ad60566fdd62e41701bcfc42bfeca5e5696ad1d47d78981575e0c51622be\",\n      \"upstream_path\": \"include/uapi/asm-generic/errno.h\"\n    },\n    {\n      \"bytes\": 27989,\n      \"git_blob\": \"ed685127a1073b175f8a15352b59749b790dd8d4\",\n      \"local_path\": \"tests/linux_reference/bitmap_complement_locked/lib/bitmap.c\",\n      \"mode\": 420,\n      \"sha256\": \"6d4ec405b29e5392f5bbbc5d2314f2dd4e9a68c7aede1d0cbd6e1ed60882fa56\",\n      \"upstream_path\": \"lib/bitmap.c\"\n    }\n  ],\n  \"repository\": \"gregkh/linux\",\n  \"schema\": \"heptakernel.native-linux-bitmap-complement-v1-linux-source-lock.v1\",\n  \"scope\": \"Bounded stable captured-byte complement leaf; separate readonly source and mutable destination, unsigned-long numeric profiles 32 and 64, unsigned-int count low32.\",\n  \"selected_functions\": [\n    \"__bitmap_complement\",\n    \"bitmap_complement\"\n  ]\n}\n"
ABI_BYTES = "{\n  \"admission_order\": [\n    \"Validate destination capture length <=4096.\",\n    \"Validate readonly source capture length <=4096.\",\n    \"Normalize raw nbits to unsigned-int low32 in both numeric profiles.\",\n    \"Zero normalized nbits succeeds with no loads/stores after both caps, including empty views.\",\n    \"Require nonzero nbits <=32768 before any rounding.\",\n    \"Require ceil(nbits/W)*(W/8) complete destination bytes, then complete source bytes, before any load/store.\",\n    \"Invert every bit of all complete words, including high tail-word bits beyond nbits; preserve the entire remaining destination allocation.\"\n  ],\n  \"default_runtime_integrated\": false,\n  \"exact_cost\": {\n    \"N\": \"complete required byte extent, 4..4096 or 8..4096\",\n    \"empty\": \"15 instructions; 4 blocks; 0 loads/stores\",\n    \"maximum_blocks\": 4104,\n    \"maximum_instructions\": 36901,\n    \"nonempty\": \"37+9*N instructions; N+8 blocks; N loads, N stores\"\n  },\n  \"expected_metadata_bytes\": 672,\n  \"export_count\": 2,\n  \"exports\": [\n    {\n      \"effect_mask\": 14,\n      \"effects\": [\n        \"read\",\n        \"write\",\n        \"trap\"\n      ],\n      \"metadata_contract\": 1,\n      \"name\": \"native_linux_bitmap_complement32_v1\",\n      \"normalization\": \"raw_nbits modulo 2^32 in both profiles\",\n      \"operation\": \"complement\",\n      \"output_argument_index\": 1,\n      \"parameter_codes\": [\n        6,\n        7,\n        1\n      ],\n      \"parameters\": [\n        \"captured:readbuf\",\n        \"destination:mutbuf\",\n        \"raw_nbits:u64\"\n      ],\n      \"result\": \"u64\",\n      \"result_code\": 1,\n      \"scalar_register_words\": 5,\n      \"unsigned_int_bits\": 32,\n      \"unsigned_long_bits\": 32\n    },\n    {\n      \"effect_mask\": 14,\n      \"effects\": [\n        \"read\",\n        \"write\",\n        \"trap\"\n      ],\n      \"metadata_contract\": 1,\n      \"name\": \"native_linux_bitmap_complement64_v1\",\n      \"normalization\": \"raw_nbits modulo 2^32 in both profiles\",\n      \"operation\": \"complement\",\n      \"output_argument_index\": 1,\n      \"parameter_codes\": [\n        6,\n        7,\n        1\n      ],\n      \"parameters\": [\n        \"captured:readbuf\",\n        \"destination:mutbuf\",\n        \"raw_nbits:u64\"\n      ],\n      \"result\": \"u64\",\n      \"result_code\": 1,\n      \"scalar_register_words\": 5,\n      \"unsigned_int_bits\": 32,\n      \"unsigned_long_bits\": 64\n    }\n  ],\n  \"failure_preserves_entire_output_root\": true,\n  \"full_linux_acceptance\": \"HOLD\",\n  \"import_count\": 0,\n  \"imports\": [],\n  \"input_domain\": \"Two independent stable resident contiguous byte views, each at most 4096 bytes; source readonly, destination mutable; exact full raw-u64 scalar carrier.\",\n  \"linux_reference\": {\n    \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n    \"lock\": \"compatibility/native-linux-bitmap-complement-v1-linux-source-lock.json\"\n  },\n  \"linux_source_lock\": \"compatibility/native-linux-bitmap-complement-v1-linux-source-lock.json\",\n  \"metadata_contract\": 1,\n  \"output\": {\n    \"dynamic_bytes\": true,\n    \"failure_errno\": {\n      \"invalid\": -22\n    },\n    \"failure_return_u64\": {\n      \"invalid\": \"18446744073709551594\"\n    },\n    \"in_place\": false,\n    \"outside_extent\": \"Every destination byte beyond ceil(low32(nbits)/W)*(W/8), including both external guards, is unchanged.\",\n    \"success_status\": 0\n  },\n  \"preconditions\": [\n    \"The destination is exclusively borrowed for the synchronous call.\",\n    \"Source and destination have disjoint roots; readonly source bytes remain unchanged.\",\n    \"No concurrent mutation, device memory, faulting pointers, kernel state, allocation or synchronization is modeled.\"\n  ],\n  \"profile\": \"hepta.hia.program.disjoint.v1\",\n  \"qualification\": {\n    \"new_guest_boots\": 0,\n    \"new_hia_compilations\": 0,\n    \"new_library_loads\": 0,\n    \"new_native_calls\": 0,\n    \"stage\": \"unexecuted_source_candidate\"\n  },\n  \"schema\": \"heptakernel.native-linux-bitmap-complement-v1-abi.v1\",\n  \"source\": \"src/linux_bitmap_complement_v1.hepta\",\n  \"source_counts\": {\n    \"blocks\": 20,\n    \"functions\": 2,\n    \"instructions\": 96\n  },\n  \"source_identity\": {\n    \"bytes\": 6459,\n    \"git_blob\": \"165b45207e1133f0e9a921e598d137f8d95807a9\",\n    \"sha256\": \"da2abbab32e2f77f6929fd6dc46e06098d69ff7bb35d6e95c1d3e9e3e402d977\"\n  },\n  \"source_interpreter_bounds\": {\n    \"active_frames\": 1,\n    \"block_fuel\": 8192,\n    \"blocks_per_function\": 32,\n    \"instruction_fuel\": 65536,\n    \"instructions_per_block\": 16,\n    \"max_source_bytes\": 65536,\n    \"max_source_lines\": 1024\n  },\n  \"support_notes\": [\n    \"Linux bitmap_complement and __bitmap_complement return void; success 0 and encoded EINVAL are this bounded wrapper's explicit status.\",\n    \"The 32/64 profile selects unsigned-long byte extent, not a claim of an executed 32-bit native ABI.\",\n    \"The observed fixed Linux generic and small-constant implementations both complement complete tail words without masking.\",\n    \"Per-byte HIA computes 255 minus each u8 using existing u64 wrapping subtraction and casts; the independent model uses a complete arbitrary-width integer XOR.\",\n    \"This leaf does not implement bitmap allocation, cpumask integration, synchronization or the complete Linux bitmap subsystem.\"\n  ]\n}\n"
PUBLIC_SOURCE = "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(native_linux_bitmap_complement32_v1,native_linux_bitmap_complement64_v1)\nfn native_linux_bitmap_complement32_v1(captured:readbuf,destination:mutbuf,raw_nbits:u64) -> (u64) effects(read,write,trap) entry(start)\nblock start(captured:readbuf,destination:mutbuf,raw_nbits:u64)\n  st_length:usize = buffer.len(destination)\n  st_cap:usize = const() {\"value\":4096}\n  st_valid:bool = compare.le(st_length,st_cap)\n  branch st_valid capture_source(captured,destination,raw_nbits) invalid()\nblock capture_source(cp_source:readbuf,cp_destination:mutbuf,cp_count:u64)\n  cp_length:usize = buffer.len(cp_source)\n  cp_cap:usize = const() {\"value\":4096}\n  cp_valid:bool = compare.le(cp_length,cp_cap)\n  branch cp_valid normalize(cp_source,cp_destination,cp_count) invalid()\nblock normalize(no_source:readbuf,no_destination:mutbuf,no_count:u64)\n  no_mask:u64 = const() {\"value\":4294967295}\n  no_nbits:u64 = bit.and(no_count,no_mask)\n  no_zero:u64 = const() {\"value\":0}\n  no_empty:bool = compare.eq(no_nbits,no_zero)\n  branch no_empty success() bound(no_source,no_destination,no_nbits)\nblock bound(bo_source:readbuf,bo_destination:mutbuf,bo_count:u64)\n  bo_limit:u64 = const() {\"value\":32768}\n  bo_valid:bool = compare.le(bo_count,bo_limit)\n  branch bo_valid extent(bo_source,bo_destination,bo_count) invalid()\nblock extent(ex_source:readbuf,ex_destination:mutbuf,ex_count:u64)\n  ex_one:u64 = const() {\"value\":1}\n  ex_last:u64 = int.sub.wrap(ex_count,ex_one)\n  ex_log_word:u64 = const() {\"value\":5}\n  ex_last_word:u64 = int.shr.checked(ex_last,ex_log_word)\n  ex_words:u64 = int.add.wrap(ex_last_word,ex_one)\n  ex_log_bytes:u64 = const() {\"value\":2}\n  ex_required:u64 = int.shl.checked(ex_words,ex_log_bytes)\n  ex_length:usize = buffer.len(ex_destination)\n  ex_length64:u64 = int.cast(ex_length) {\"mode\":\"wrap\"}\n  ex_enough:bool = compare.ge(ex_length64,ex_required)\n  branch ex_enough source_extent(ex_source,ex_destination,ex_required) invalid()\nblock source_extent(se_source:readbuf,se_destination:mutbuf,se_required:u64)\n  se_length:usize = buffer.len(se_source)\n  se_length64:u64 = int.cast(se_length) {\"mode\":\"wrap\"}\n  se_enough:bool = compare.ge(se_length64,se_required)\n  branch se_enough initialize(se_source,se_destination,se_required) invalid()\nblock initialize(in_source:readbuf,in_destination:mutbuf,in_required:u64)\n  in_zero:usize = const() {\"value\":0}\n  in_limit:usize = int.cast(in_required) {\"mode\":\"wrap\"}\n  in_one:usize = const() {\"value\":1}\n  jump copy(in_source,in_destination,in_zero,in_limit,in_one)\nblock copy(co_source:readbuf,co_destination:mutbuf,co_at:usize,co_limit:usize,co_one:usize)\n  co_value:u8 = buffer.load(co_source,co_at)\n  co_mask:u64 = const() {\"value\":255}\n  co_wide:u64 = int.cast(co_value) {\"mode\":\"wrap\"}\n  co_inverse:u64 = int.sub.wrap(co_mask,co_wide)\n  co_byte:u8 = int.cast(co_inverse) {\"mode\":\"wrap\"}\n  _ = buffer.store(co_destination,co_at,co_byte)\n  co_next:usize = int.add.wrap(co_at,co_one)\n  co_more:bool = compare.lt(co_next,co_limit)\n  branch co_more copy(co_source,co_destination,co_next,co_limit,co_one) success()\nblock success()\n  success_status:u64 = const() {\"value\":0}\n  ret(success_status)\nblock invalid()\n  invalid_errno:u64 = const() {\"value\":18446744073709551594}\n  ret(invalid_errno)\nend\nfn native_linux_bitmap_complement64_v1(captured:readbuf,destination:mutbuf,raw_nbits:u64) -> (u64) effects(read,write,trap) entry(start)\nblock start(captured:readbuf,destination:mutbuf,raw_nbits:u64)\n  st_length:usize = buffer.len(destination)\n  st_cap:usize = const() {\"value\":4096}\n  st_valid:bool = compare.le(st_length,st_cap)\n  branch st_valid capture_source(captured,destination,raw_nbits) invalid()\nblock capture_source(cp_source:readbuf,cp_destination:mutbuf,cp_count:u64)\n  cp_length:usize = buffer.len(cp_source)\n  cp_cap:usize = const() {\"value\":4096}\n  cp_valid:bool = compare.le(cp_length,cp_cap)\n  branch cp_valid normalize(cp_source,cp_destination,cp_count) invalid()\nblock normalize(no_source:readbuf,no_destination:mutbuf,no_count:u64)\n  no_mask:u64 = const() {\"value\":4294967295}\n  no_nbits:u64 = bit.and(no_count,no_mask)\n  no_zero:u64 = const() {\"value\":0}\n  no_empty:bool = compare.eq(no_nbits,no_zero)\n  branch no_empty success() bound(no_source,no_destination,no_nbits)\nblock bound(bo_source:readbuf,bo_destination:mutbuf,bo_count:u64)\n  bo_limit:u64 = const() {\"value\":32768}\n  bo_valid:bool = compare.le(bo_count,bo_limit)\n  branch bo_valid extent(bo_source,bo_destination,bo_count) invalid()\nblock extent(ex_source:readbuf,ex_destination:mutbuf,ex_count:u64)\n  ex_one:u64 = const() {\"value\":1}\n  ex_last:u64 = int.sub.wrap(ex_count,ex_one)\n  ex_log_word:u64 = const() {\"value\":6}\n  ex_last_word:u64 = int.shr.checked(ex_last,ex_log_word)\n  ex_words:u64 = int.add.wrap(ex_last_word,ex_one)\n  ex_log_bytes:u64 = const() {\"value\":3}\n  ex_required:u64 = int.shl.checked(ex_words,ex_log_bytes)\n  ex_length:usize = buffer.len(ex_destination)\n  ex_length64:u64 = int.cast(ex_length) {\"mode\":\"wrap\"}\n  ex_enough:bool = compare.ge(ex_length64,ex_required)\n  branch ex_enough source_extent(ex_source,ex_destination,ex_required) invalid()\nblock source_extent(se_source:readbuf,se_destination:mutbuf,se_required:u64)\n  se_length:usize = buffer.len(se_source)\n  se_length64:u64 = int.cast(se_length) {\"mode\":\"wrap\"}\n  se_enough:bool = compare.ge(se_length64,se_required)\n  branch se_enough initialize(se_source,se_destination,se_required) invalid()\nblock initialize(in_source:readbuf,in_destination:mutbuf,in_required:u64)\n  in_zero:usize = const() {\"value\":0}\n  in_limit:usize = int.cast(in_required) {\"mode\":\"wrap\"}\n  in_one:usize = const() {\"value\":1}\n  jump copy(in_source,in_destination,in_zero,in_limit,in_one)\nblock copy(co_source:readbuf,co_destination:mutbuf,co_at:usize,co_limit:usize,co_one:usize)\n  co_value:u8 = buffer.load(co_source,co_at)\n  co_mask:u64 = const() {\"value\":255}\n  co_wide:u64 = int.cast(co_value) {\"mode\":\"wrap\"}\n  co_inverse:u64 = int.sub.wrap(co_mask,co_wide)\n  co_byte:u8 = int.cast(co_inverse) {\"mode\":\"wrap\"}\n  _ = buffer.store(co_destination,co_at,co_byte)\n  co_next:usize = int.add.wrap(co_at,co_one)\n  co_more:bool = compare.lt(co_next,co_limit)\n  branch co_more copy(co_source,co_destination,co_next,co_limit,co_one) success()\nblock success()\n  success_status:u64 = const() {\"value\":0}\n  ret(success_status)\nblock invalid()\n  invalid_errno:u64 = const() {\"value\":18446744073709551594}\n  ret(invalid_errno)\nend\n"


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
    require(active is None and tuple(functions) == EXPORTS, "exact two-function scope")
    counts = {"functions": len(functions),
              "blocks": sum(line.startswith("block ") for line in text.splitlines()),
              "instructions": sum(line.startswith("  ") for line in text.splitlines())}
    require(counts == {"functions": 2, "blocks": 20, "instructions": 96},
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
