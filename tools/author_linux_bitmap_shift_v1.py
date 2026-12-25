#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Deterministic bounded generic bitmap-shift HIA and ABI author; no machine execution."""
import argparse
import hashlib
import json
import re
import stat
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = "src/linux_bitmap_shift_v1.hepta"
ABI = "compatibility/native-linux-bitmap-shift-v1-abi.json"
LINUX_LOCK = "compatibility/native-linux-bitmap-shift-v1-linux-source-lock.json"
EXPORTS = ("native_linux_bitmap_shift_left32_v1","native_linux_bitmap_shift_left64_v1","native_linux_bitmap_shift_right32_v1","native_linux_bitmap_shift_right64_v1",)
CORE_PATHS = (
    "src/linux_bitmap_shift_v1.hepta",
    "compatibility/native-linux-bitmap-shift-v1-abi.json",
    "compatibility/native-linux-bitmap-shift-v1-linux-source-lock.json",
    "tools/author_linux_bitmap_shift_v1.py",
    "tests/linux_bitmap_shift_v1_reference.py",
    "tests/linux_bitmap_shift_v1_cases.py",
    "tests/linux_bitmap_shift_v1_text.py",
    "tests/test_linux_bitmap_shift_v1.py",
    "docs/native-linux-bitmap-shift-v1.md",
    "tests/fixtures/linux_bitmap_shift_v1/hia-whole-inverse.json",
    "tests/fixtures/linux_bitmap_shift_v1/reference-whole-inverse.json",
    "tests/fixtures/linux_bitmap_shift_v1/cases-whole-inverse.json",
    "tests/fixtures/linux_bitmap_shift_v1/typed-whole-inverse.json",
    "tests/fixtures/linux_bitmap_shift_v1/author-whole-inverse.json",
    "tests/fixtures/linux_bitmap_shift_v1/controls-whole-inverse.json",
    "tests/fixtures/linux_bitmap_shift_v1/abi-whole-inverse.json",
    "tests/fixtures/linux_bitmap_shift_v1/lock-whole-inverse.json",
    "tests/fixtures/linux_bitmap_shift_v1/doc-whole-inverse.json",
)

PINS = json.loads(r'''[
  {
    "bytes": 31839,
    "git_blob": "7df1573a409c3c4959d119c337672965e27d5102",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_shift_locked/include/linux/bitmap.h",
    "sha256": "394f0003abc46eae306b4eaacf1467aaa5afed74618b2585945a5848f822d38f"
  },
  {
    "bytes": 139,
    "git_blob": "55debf105a5d610c592e5c53a4153018ea1ae2c6",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_shift_locked/include/linux/align.h",
    "sha256": "4da2b94e368dab1745dc81e83bd29f580c6620e4f3fa19c871a77b10c31bee36"
  },
  {
    "bytes": 551,
    "git_blob": "02dd8626b5c5aa59d2ee0b15799b6e9adb343f65",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_shift_locked/include/vdso/align.h",
    "sha256": "8e7ce9486c193d4a46395d4f14d56c01a0f9e06e95fd4d5bdd9b35a236d98ff8"
  },
  {
    "bytes": 196,
    "git_blob": "94b385ad438d3c0e1f120c89a9147cdbac1166b3",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_shift_locked/include/vdso/const.h",
    "sha256": "063bec23979bceeb3207d1778776bd86eb44d0f5dd6e30b2b4c39cedc2e32490"
  },
  {
    "bytes": 2185,
    "git_blob": "565f309b9df8b158b8c5f91ccec25b55e957480d",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_shift_locked/include/uapi/linux/const.h",
    "sha256": "806c87c44e0a1a267b996c669ef36faeec94fee46bc4513f0d332d2169718855"
  },
  {
    "bytes": 100,
    "git_blob": "81b8aae5a8559c9fabf0665c48d8e8659db4f239",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_shift_locked/include/linux/const.h",
    "sha256": "17aaf8663019f1988881952a031fa12aefa9127af9ea1d546202af632b2f0adf"
  },
  {
    "bytes": 1466,
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_shift_locked/include/asm-generic/bitsperlong.h",
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b"
  },
  {
    "bytes": 321,
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_shift_locked/arch/x86/include/uapi/asm/bitsperlong.h",
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43"
  },
  {
    "bytes": 1107,
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_shift_locked/include/uapi/asm-generic/bitsperlong.h",
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6"
  },
  {
    "bytes": 2901,
    "git_blob": "b7509f15718e620d5508040e84c456c9ce96618f",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_shift_locked/include/linux/bits.h",
    "sha256": "6a9733a90bf9287535cbe4b5da6362d7107c1fc505bf2b24186ac3c7f514a77c"
  },
  {
    "bytes": 10494,
    "git_blob": "657eab2725ceff50516fd807458620c5ea5a1b86",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_shift_locked/include/linux/bitops.h",
    "sha256": "fdee528a2e2a17a568d305dd40cfa6f1bea510e155a0ed32df53bfda47a45209"
  },
  {
    "bytes": 19201,
    "git_blob": "5702daca4326b7ebbfcecf6a84f710fe75ef8542",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_shift_locked/include/linux/string.h",
    "sha256": "4dbc380b35f81d4e3992abae48fbb23b4f392fd28f633d0d96114be166d5dfd5"
  },
  {
    "bytes": 18566,
    "git_blob": "a3778d5aab4afd2a1f1449ef8984ee6e33d8d56c",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_shift_locked/lib/string.c",
    "sha256": "708fd782a7c09e0b04b2eafa87007004ffb81283e0ac37941f59738a9288f497"
  },
  {
    "bytes": 7039,
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_shift_locked/include/linux/types.h",
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6"
  },
  {
    "bytes": 863,
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_shift_locked/include/asm-generic/int-ll64.h",
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a"
  },
  {
    "bytes": 879,
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_shift_locked/include/uapi/asm-generic/int-ll64.h",
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc"
  },
  {
    "bytes": 248,
    "git_blob": "7ad4dd01b8bf06ea32de159e04ab96bf2396dec0",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_shift_locked/include/uapi/asm-generic/types.h",
    "sha256": "e768a8355242ccf2c18e629ff7cebd9cbeda19e7f6823e16f163efa02ce29d35"
  },
  {
    "bytes": 2035,
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_shift_locked/include/uapi/linux/types.h",
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd"
  },
  {
    "bytes": 1481,
    "git_blob": "8b0c754bab02562b28ac7e7a539c7652764cdbb7",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_shift_locked/include/linux/errno.h",
    "sha256": "e49469284a3014e6cbca27f852a75e4e540818d38b33edff7eb2c4fe8dd268c6"
  },
  {
    "bytes": 23,
    "git_blob": "70f2bd34e3354bc551ae6d0481f752c642ad6a40",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_shift_locked/include/uapi/linux/errno.h",
    "sha256": "a47fb2f49bce0546a1e88805cec954338abb1b2ac87de042166e8e3a74b23261"
  },
  {
    "bytes": 1612,
    "git_blob": "9653140bff92dd2ee5a261a66dfe6c5687c3e956",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_shift_locked/include/uapi/asm-generic/errno-base.h",
    "sha256": "2c148e92b8318deeb767fabd60822113e575ee664ff09a1873aed8f7a495793c"
  },
  {
    "bytes": 5826,
    "git_blob": "bd78e69e0a43f190dffb9870e9cc68d5391f2b8d",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_shift_locked/include/uapi/asm-generic/errno.h",
    "sha256": "66a5ad60566fdd62e41701bcfc42bfeca5e5696ad1d47d78981575e0c51622be"
  },
  {
    "bytes": 27989,
    "git_blob": "ed685127a1073b175f8a15352b59749b790dd8d4",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_shift_locked/lib/bitmap.c",
    "sha256": "6d4ec405b29e5392f5bbbc5d2314f2dd4e9a68c7aede1d0cbd6e1ed60882fa56"
  },
  {
    "bytes": 4436,
    "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f",
    "mode": 420,
    "path": "compatibility/hia-link-disjoint-toolchain-lock.json",
    "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04"
  },
  {
    "bytes": 6459,
    "git_blob": "165b45207e1133f0e9a921e598d137f8d95807a9",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_shift_v1/hia-parent.hepta.txt",
    "sha256": "da2abbab32e2f77f6929fd6dc46e06098d69ff7bb35d6e95c1d3e9e3e402d977"
  },
  {
    "bytes": 2342,
    "git_blob": "dab0f9c9d5e1fd358a0758f847f4a39d2411e36d",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_shift_v1/reference-parent.py.txt",
    "sha256": "4862c3a9babdd580bad7a7dfa60a606f562c2059e6657d76169c49a3f76b5b5a"
  },
  {
    "bytes": 2568,
    "git_blob": "e619a91473c4c795b2c5a82aa747c14c7d30c3b0",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_shift_v1/cases-parent.py.txt",
    "sha256": "cb25bb5b3ffb49acee5f537df0c5cdb635091489f6c2511e13fc9ce334eebdc3"
  },
  {
    "bytes": 17625,
    "git_blob": "1a44940382bd40cd8d47ff4d034f60aa69d4a750",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_shift_v1/typed-parent.py.txt",
    "sha256": "febbf7d7be3695804c080e0eb7630f6b241c6f31e540f668db866c3b83dbe412"
  },
  {
    "bytes": 43398,
    "git_blob": "6e7b5588f4b65dd0c07805c516890641e10cf561",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_shift_v1/author-parent.py.txt",
    "sha256": "404bb49e1c86d9ea6e2745cd8cc834f9349d3f1492f638cc3c541b750c7553b3"
  },
  {
    "bytes": 95160,
    "git_blob": "9813531d25a6664e1c4def8e4dce065edbd1630c",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_shift_v1/controls-parent.py.txt",
    "sha256": "0ebf20778deda7397a9ceeae43dc9d2ebfbebaafa5e389811b7d8ce2f2dced3e"
  },
  {
    "bytes": 5129,
    "git_blob": "11c6714bb836cd48d15a6417fb20b8841b1cbb74",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_shift_v1/abi-parent.json.txt",
    "sha256": "5fb9df850038591a27c47f7f4d864a4a86c443aaf7f4037484b143a231ed9ec6"
  },
  {
    "bytes": 14176,
    "git_blob": "374c61d3e23e2184109b69eb5ab464bc855ce8e9",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_shift_v1/lock-parent.json.txt",
    "sha256": "b9714ed9fa784052d4bb72d955208affd45d2ecec042dd4d39a9e361e3df1c33"
  },
  {
    "bytes": 7486,
    "git_blob": "ffbd69a05866687c672b986a754924dcba87f7ec",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_shift_v1/doc-parent.md.txt",
    "sha256": "5816934147e48f862c7bdbcc2092f24a0c18d62caf76896944922acafb0dde8b"
  },
  {
    "bytes": 21035,
    "git_blob": "61978d6fae5e82eac8dbd1da27f7bd87fe97e017",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_shift_v1/literal-goldens.py.txt",
    "sha256": "68e9abcce8c713df1aaa57f98c1df0ef55cdc52cc3f688d5f09c1121aaeebc30"
  }
]''')
LINUX_LOCK_BYTES = "{\n  \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n  \"definitions\": [\n    {\n      \"bytes\": 643,\n      \"first_line\": 138,\n      \"git_blob\": \"9899cb421ddda1f2f80c20bcad511700f1a0abb4\",\n      \"mode\": 420,\n      \"sha256\": \"6c4a56ab0bea8b153473e13e3ed10ec8de72ddf21d003cdf4944421548196a13\",\n      \"text\": \"void __bitmap_shift_left(unsigned long *dst, const unsigned long *src,\\n\\t\\t\\tunsigned int shift, unsigned int nbits)\\n{\\n\\tint k;\\n\\tunsigned int lim = BITS_TO_LONGS(nbits);\\n\\tunsigned int off = shift/BITS_PER_LONG, rem = shift % BITS_PER_LONG;\\n\\tfor (k = lim - off - 1; k >= 0; --k) {\\n\\t\\tunsigned long upper, lower;\\n\\n\\t\\t/*\\n\\t\\t * If shift is not word aligned, take upper rem bits of\\n\\t\\t * word below and make them the bottom rem bits of result.\\n\\t\\t */\\n\\t\\tif (rem && k > 0)\\n\\t\\t\\tlower = src[k - 1] >> (BITS_PER_LONG - rem);\\n\\t\\telse\\n\\t\\t\\tlower = 0;\\n\\t\\tupper = src[k] << rem;\\n\\t\\tdst[k + off] = lower | upper;\\n\\t}\\n\\tif (off)\\n\\t\\tmemset(dst, 0, off*sizeof(unsigned long));\\n}\\n\",\n      \"upstream_path\": \"lib/bitmap.c\"\n    },\n    {\n      \"bytes\": 286,\n      \"first_line\": 575,\n      \"git_blob\": \"d256dc36a1cf078188c62a78cab6e72d4d18c816\",\n      \"mode\": 420,\n      \"sha256\": \"3383055231bb40930d160347ee9663da96357a0cac96bec128979afec9ab2ba8\",\n      \"text\": \"static __always_inline\\nvoid bitmap_shift_left(unsigned long *dst, const unsigned long *src,\\n\\t\\t       unsigned int shift, unsigned int nbits)\\n{\\n\\tif (small_const_nbits(nbits))\\n\\t\\t*dst = (*src << shift) & BITMAP_LAST_WORD_MASK(nbits);\\n\\telse\\n\\t\\t__bitmap_shift_left(dst, src, shift, nbits);\\n}\\n\",\n      \"upstream_path\": \"include/linux/bitmap.h\"\n    },\n    {\n      \"bytes\": 116,\n      \"first_line\": 163,\n      \"git_blob\": \"ce9e93e81fec3e9f011bada27406892b8f90c49c\",\n      \"mode\": 420,\n      \"sha256\": \"b3ad93d6ad224b8d1556af2821f4aa2e8ee09976dab8c294daaf2bca7c9d24b5\",\n      \"text\": \"void __bitmap_shift_left(unsigned long *dst, const unsigned long *src,\\n\\t\\t\\t unsigned int shift, unsigned int nbits);\\n\",\n      \"upstream_path\": \"include/linux/bitmap.h\"\n    },\n    {\n      \"bytes\": 820,\n      \"first_line\": 93,\n      \"git_blob\": \"2796f15301a1ae95faaae3d57512544405546846\",\n      \"mode\": 420,\n      \"sha256\": \"373f9dd7ea8f30b151f03294092cc8e332c95926d7e4d8043af7fc770fb79084\",\n      \"text\": \"void __bitmap_shift_right(unsigned long *dst, const unsigned long *src,\\n\\t\\t\\tunsigned shift, unsigned nbits)\\n{\\n\\tunsigned k, lim = BITS_TO_LONGS(nbits);\\n\\tunsigned off = shift/BITS_PER_LONG, rem = shift % BITS_PER_LONG;\\n\\tunsigned long mask = BITMAP_LAST_WORD_MASK(nbits);\\n\\tfor (k = 0; off + k < lim; ++k) {\\n\\t\\tunsigned long upper, lower;\\n\\n\\t\\t/*\\n\\t\\t * If shift is not word aligned, take lower rem bits of\\n\\t\\t * word above and make them the top rem bits of result.\\n\\t\\t */\\n\\t\\tif (!rem || off + k + 1 >= lim)\\n\\t\\t\\tupper = 0;\\n\\t\\telse {\\n\\t\\t\\tupper = src[off + k + 1];\\n\\t\\t\\tif (off + k + 1 == lim - 1)\\n\\t\\t\\t\\tupper &= mask;\\n\\t\\t\\tupper <<= (BITS_PER_LONG - rem);\\n\\t\\t}\\n\\t\\tlower = src[off + k];\\n\\t\\tif (off + k == lim - 1)\\n\\t\\t\\tlower &= mask;\\n\\t\\tlower >>= rem;\\n\\t\\tdst[k] = lower | upper;\\n\\t}\\n\\tif (off)\\n\\t\\tmemset(&dst[lim - off], 0, off*sizeof(unsigned long));\\n}\\n\",\n      \"upstream_path\": \"lib/bitmap.c\"\n    },\n    {\n      \"bytes\": 282,\n      \"first_line\": 565,\n      \"git_blob\": \"5cd3e1e3814c43d9c5bf8fa09969a3b0356537ea\",\n      \"mode\": 420,\n      \"sha256\": \"20eadd2d591c391b1bb76c5d43fb534172e87e85bc0181fcf10888d025807c6d\",\n      \"text\": \"static __always_inline\\nvoid bitmap_shift_right(unsigned long *dst, const unsigned long *src,\\n\\t\\t\\tunsigned int shift, unsigned int nbits)\\n{\\n\\tif (small_const_nbits(nbits))\\n\\t\\t*dst = (*src & BITMAP_LAST_WORD_MASK(nbits)) >> shift;\\n\\telse\\n\\t\\t__bitmap_shift_right(dst, src, shift, nbits);\\n}\\n\",\n      \"upstream_path\": \"include/linux/bitmap.h\"\n    },\n    {\n      \"bytes\": 118,\n      \"first_line\": 161,\n      \"git_blob\": \"7e23b310563452d5e1a370c3394c71f0f19a4f58\",\n      \"mode\": 420,\n      \"sha256\": \"06d3a085af34617d1677630b2a0ffd16d2539dc4649a94c768244001fdd6c34a\",\n      \"text\": \"void __bitmap_shift_right(unsigned long *dst, const unsigned long *src,\\n\\t\\t\\t  unsigned int shift, unsigned int nbits);\\n\",\n      \"upstream_path\": \"include/linux/bitmap.h\"\n    },\n    {\n      \"bytes\": 73,\n      \"first_line\": 11,\n      \"git_blob\": \"fc76272c276d9e3b4cca6edd5715841f346a37ce\",\n      \"mode\": 420,\n      \"sha256\": \"1ea243f410bc0597ec692f54b3554c7da69153ce373fe8d70c7902502ae9c16d\",\n      \"text\": \"#define BITS_TO_LONGS(nr)\\t__KERNEL_DIV_ROUND_UP(nr, BITS_PER_TYPE(long))\\n\",\n      \"upstream_path\": \"include/linux/bitops.h\"\n    },\n    {\n      \"bytes\": 84,\n      \"first_line\": 12,\n      \"git_blob\": \"53c8de7621ae7e87fd84222d91bb2ccbd71ae7fb\",\n      \"mode\": 420,\n      \"sha256\": \"faa1bd46d03b67f2f0f9e95b7e291a807afa83abdfb10fd54ce8937b1b3636b7\",\n      \"text\": \"#define BITS_PER_BYTE\\t\\t8\\n#define BITS_PER_TYPE(type)\\t(sizeof(type) * BITS_PER_BYTE)\\n\",\n      \"upstream_path\": \"include/linux/bits.h\"\n    },\n    {\n      \"bytes\": 60,\n      \"first_line\": 51,\n      \"git_blob\": \"543265e57a7d842f7944f5581769bf1ad8cefdce\",\n      \"mode\": 420,\n      \"sha256\": \"c0ee4615033348a7a630fdbeb9be51e18a7b5567c69a427eaca7f7b6e8df0b1e\",\n      \"text\": \"#define __KERNEL_DIV_ROUND_UP(n, d) (((n) + (d) - 1) / (d))\\n\",\n      \"upstream_path\": \"include/uapi/linux/const.h\"\n    },\n    {\n      \"bytes\": 109,\n      \"first_line\": 44,\n      \"git_blob\": \"dfff1006c5ef8398a63eb43474c7dd742b6219ea\",\n      \"mode\": 420,\n      \"sha256\": \"7a46d7baeb5b5baa6d6f24dc3ef2785c4514a609e71a95e1884b3c5a002b23ed\",\n      \"text\": \"#define small_const_nbits(nbits) \\\\\\n\\t(__builtin_constant_p(nbits) && (nbits) <= BITS_PER_LONG && (nbits) > 0)\\n\",\n      \"upstream_path\": \"include/asm-generic/bitsperlong.h\"\n    },\n    {\n      \"bytes\": 102,\n      \"first_line\": 8,\n      \"git_blob\": \"df5cc30f3b147c6a87a6c59616580838c380b18c\",\n      \"mode\": 420,\n      \"sha256\": \"97832b73ba41d6a6cfa3a3a570fab328b208f695801d6e216312ea6b1f3d98d6\",\n      \"text\": \"#ifdef CONFIG_64BIT\\n#define BITS_PER_LONG 64\\n#else\\n#define BITS_PER_LONG 32\\n#endif /* CONFIG_64BIT */\\n\",\n      \"upstream_path\": \"include/asm-generic/bitsperlong.h\"\n    },\n    {\n      \"bytes\": 116,\n      \"first_line\": 5,\n      \"git_blob\": \"3a784e4eaea242fc6377c8d62593563736b4b595\",\n      \"mode\": 420,\n      \"sha256\": \"38bd9ed8912aee6b1bd79c538477d31d1e2ee84e854b1f1261ec11fcb7a2a0b5\",\n      \"text\": \"#if defined(__x86_64__) && !defined(__ILP32__)\\n# define __BITS_PER_LONG 64\\n#else\\n# define __BITS_PER_LONG 32\\n#endif\\n\",\n      \"upstream_path\": \"arch/x86/include/uapi/asm/bitsperlong.h\"\n    },\n    {\n      \"bytes\": 58,\n      \"first_line\": 26,\n      \"git_blob\": \"b5966c2e23184c512dbf051c6a2092150369ad02\",\n      \"mode\": 420,\n      \"sha256\": \"85db07b6d1ef00d62b9dbc7a09e06b7981f5d8d78ff2ace3630c979f2b789bf9\",\n      \"text\": \"typedef __signed__ int __s32;\\ntypedef unsigned int __u32;\\n\",\n      \"upstream_path\": \"include/uapi/asm-generic/int-ll64.h\"\n    },\n    {\n      \"bytes\": 76,\n      \"first_line\": 20,\n      \"git_blob\": \"426883272df5bb68585b72323151ba004787918f\",\n      \"mode\": 420,\n      \"sha256\": \"2e2cd6d3afcadc8ceef656a90dea40b8b77eac1fb094ba443dddbc0a1d25e5a7\",\n      \"text\": \"typedef __s32 s32;\\ntypedef __u32 u32;\\ntypedef __s64 s64;\\ntypedef __u64 u64;\\n\",\n      \"upstream_path\": \"include/asm-generic/int-ll64.h\"\n    },\n    {\n      \"bytes\": 42,\n      \"first_line\": 26,\n      \"git_blob\": \"2c5711a2e225ee13df46b874d4384d34ee6c7b3f\",\n      \"mode\": 420,\n      \"sha256\": \"c52371d89f5c699e8366b35f9874a0e84f750453c8234c05e8d3e103add3280b\",\n      \"text\": \"#define\\tEINVAL\\t\\t22\\t/* Invalid argument */\\n\",\n      \"upstream_path\": \"include/uapi/asm-generic/errno-base.h\"\n    },\n    {\n      \"bytes\": 80,\n      \"first_line\": 237,\n      \"git_blob\": \"331c8bff7f150d0dec07fba7c76829e2357d4c57\",\n      \"mode\": 420,\n      \"sha256\": \"e626f2369078bbd2075c42414af7e3925e1be418ff4aff85263dbf9348af061b\",\n      \"text\": \"#define BITMAP_LAST_WORD_MASK(nbits) (~0UL >> (-(nbits) & (BITS_PER_LONG - 1)))\\n\",\n      \"upstream_path\": \"include/linux/bitmap.h\"\n    }\n  ],\n  \"exact_source_notes\": [\n    \"lib/bitmap.c __bitmap_shift_left shifts complete unsigned-long words and carries bits without a final nbits mask; bits above nbits in its final full word remain observable.\",\n    \"lib/bitmap.c __bitmap_shift_right masks every loaded final source word using BITMAP_LAST_WORD_MASK(nbits), then shifts and carries; high source tail bits cannot enter lower output bits.\",\n    \"include/linux/bitmap.h small_const_nbits left specialization additionally masks the output to nbits. This differs from the generic path for non-word counts, including shift zero. The four exports intentionally bind the dynamic-nbits generic value profile, not all compiler-specialized public wrapper paths.\",\n    \"The unsigned shift and nbits parameters are unsigned int in both numeric profiles: raw u64 carriers are normalized to low32. small_const_nbits excludes zero.\",\n    \"Nonzero nbits<=32768 and both complete ceil-word extents are checked before any access. This wrapper then requires floor(low32(shift)/W)<=ceil(nbits/W). Generic C off>lim can address before/after the logical destination in its memset; the wrapper rejects instead of inventing Linux output for that domain.\",\n    \"off==lim empties the C copying loop and zeros exactly lim words; the admitted partial-word remainder also yields all-zero output. The left k initialization uses the fixed Linux two's-complement unsigned-to-int -1 loop convention on this boundary.\",\n    \"After both 4096-byte capture caps, normalized zero count succeeds without access and ignores shift. For zero count with nonzero whole-word offset this deliberately avoids the unsafe generic C memset; this is an explicit bounded admission rule, not universal Linux equivalence.\",\n    \"Within the safe domain, left shift>=nbits may retain nonzero high tail bits until shift reaches the padded complete-word bit extent; right shift>=nbits is zero. Neither rule is replaced by a common shift>=nbits policy.\",\n    \"Source and destination have disjoint stable resident roots. Original C in-place traversal order, arbitrary pointers, overlapping roots, concurrent/device memory and faults are outside this profile. HIA byte-load order is an implementation choice for this captured value contract.\"\n  ],\n  \"files\": [\n    {\n      \"bytes\": 31839,\n      \"git_blob\": \"7df1573a409c3c4959d119c337672965e27d5102\",\n      \"local_path\": \"tests/linux_reference/bitmap_shift_locked/include/linux/bitmap.h\",\n      \"mode\": 420,\n      \"sha256\": \"394f0003abc46eae306b4eaacf1467aaa5afed74618b2585945a5848f822d38f\",\n      \"upstream_path\": \"include/linux/bitmap.h\"\n    },\n    {\n      \"bytes\": 139,\n      \"git_blob\": \"55debf105a5d610c592e5c53a4153018ea1ae2c6\",\n      \"local_path\": \"tests/linux_reference/bitmap_shift_locked/include/linux/align.h\",\n      \"mode\": 420,\n      \"sha256\": \"4da2b94e368dab1745dc81e83bd29f580c6620e4f3fa19c871a77b10c31bee36\",\n      \"upstream_path\": \"include/linux/align.h\"\n    },\n    {\n      \"bytes\": 551,\n      \"git_blob\": \"02dd8626b5c5aa59d2ee0b15799b6e9adb343f65\",\n      \"local_path\": \"tests/linux_reference/bitmap_shift_locked/include/vdso/align.h\",\n      \"mode\": 420,\n      \"sha256\": \"8e7ce9486c193d4a46395d4f14d56c01a0f9e06e95fd4d5bdd9b35a236d98ff8\",\n      \"upstream_path\": \"include/vdso/align.h\"\n    },\n    {\n      \"bytes\": 196,\n      \"git_blob\": \"94b385ad438d3c0e1f120c89a9147cdbac1166b3\",\n      \"local_path\": \"tests/linux_reference/bitmap_shift_locked/include/vdso/const.h\",\n      \"mode\": 420,\n      \"sha256\": \"063bec23979bceeb3207d1778776bd86eb44d0f5dd6e30b2b4c39cedc2e32490\",\n      \"upstream_path\": \"include/vdso/const.h\"\n    },\n    {\n      \"bytes\": 2185,\n      \"git_blob\": \"565f309b9df8b158b8c5f91ccec25b55e957480d\",\n      \"local_path\": \"tests/linux_reference/bitmap_shift_locked/include/uapi/linux/const.h\",\n      \"mode\": 420,\n      \"sha256\": \"806c87c44e0a1a267b996c669ef36faeec94fee46bc4513f0d332d2169718855\",\n      \"upstream_path\": \"include/uapi/linux/const.h\"\n    },\n    {\n      \"bytes\": 100,\n      \"git_blob\": \"81b8aae5a8559c9fabf0665c48d8e8659db4f239\",\n      \"local_path\": \"tests/linux_reference/bitmap_shift_locked/include/linux/const.h\",\n      \"mode\": 420,\n      \"sha256\": \"17aaf8663019f1988881952a031fa12aefa9127af9ea1d546202af632b2f0adf\",\n      \"upstream_path\": \"include/linux/const.h\"\n    },\n    {\n      \"bytes\": 1466,\n      \"git_blob\": \"90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0\",\n      \"local_path\": \"tests/linux_reference/bitmap_shift_locked/include/asm-generic/bitsperlong.h\",\n      \"mode\": 420,\n      \"sha256\": \"58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b\",\n      \"upstream_path\": \"include/asm-generic/bitsperlong.h\"\n    },\n    {\n      \"bytes\": 321,\n      \"git_blob\": \"5d72c84588388793d0d54a21b8252c48af3347d6\",\n      \"local_path\": \"tests/linux_reference/bitmap_shift_locked/arch/x86/include/uapi/asm/bitsperlong.h\",\n      \"mode\": 420,\n      \"sha256\": \"8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43\",\n      \"upstream_path\": \"arch/x86/include/uapi/asm/bitsperlong.h\"\n    },\n    {\n      \"bytes\": 1107,\n      \"git_blob\": \"fadb3f857f2855db40dca88333d977e6a51b4c11\",\n      \"local_path\": \"tests/linux_reference/bitmap_shift_locked/include/uapi/asm-generic/bitsperlong.h\",\n      \"mode\": 420,\n      \"sha256\": \"fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6\",\n      \"upstream_path\": \"include/uapi/asm-generic/bitsperlong.h\"\n    },\n    {\n      \"bytes\": 2901,\n      \"git_blob\": \"b7509f15718e620d5508040e84c456c9ce96618f\",\n      \"local_path\": \"tests/linux_reference/bitmap_shift_locked/include/linux/bits.h\",\n      \"mode\": 420,\n      \"sha256\": \"6a9733a90bf9287535cbe4b5da6362d7107c1fc505bf2b24186ac3c7f514a77c\",\n      \"upstream_path\": \"include/linux/bits.h\"\n    },\n    {\n      \"bytes\": 10494,\n      \"git_blob\": \"657eab2725ceff50516fd807458620c5ea5a1b86\",\n      \"local_path\": \"tests/linux_reference/bitmap_shift_locked/include/linux/bitops.h\",\n      \"mode\": 420,\n      \"sha256\": \"fdee528a2e2a17a568d305dd40cfa6f1bea510e155a0ed32df53bfda47a45209\",\n      \"upstream_path\": \"include/linux/bitops.h\"\n    },\n    {\n      \"bytes\": 19201,\n      \"git_blob\": \"5702daca4326b7ebbfcecf6a84f710fe75ef8542\",\n      \"local_path\": \"tests/linux_reference/bitmap_shift_locked/include/linux/string.h\",\n      \"mode\": 420,\n      \"sha256\": \"4dbc380b35f81d4e3992abae48fbb23b4f392fd28f633d0d96114be166d5dfd5\",\n      \"upstream_path\": \"include/linux/string.h\"\n    },\n    {\n      \"bytes\": 18566,\n      \"git_blob\": \"a3778d5aab4afd2a1f1449ef8984ee6e33d8d56c\",\n      \"local_path\": \"tests/linux_reference/bitmap_shift_locked/lib/string.c\",\n      \"mode\": 420,\n      \"sha256\": \"708fd782a7c09e0b04b2eafa87007004ffb81283e0ac37941f59738a9288f497\",\n      \"upstream_path\": \"lib/string.c\"\n    },\n    {\n      \"bytes\": 7039,\n      \"git_blob\": \"53e0adca4b9fb516e5b7bbcaadeced855fa567b2\",\n      \"local_path\": \"tests/linux_reference/bitmap_shift_locked/include/linux/types.h\",\n      \"mode\": 420,\n      \"sha256\": \"d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6\",\n      \"upstream_path\": \"include/linux/types.h\"\n    },\n    {\n      \"bytes\": 863,\n      \"git_blob\": \"a248545f1e18ca3919a3971fa2df23ec09194807\",\n      \"local_path\": \"tests/linux_reference/bitmap_shift_locked/include/asm-generic/int-ll64.h\",\n      \"mode\": 420,\n      \"sha256\": \"6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a\",\n      \"upstream_path\": \"include/asm-generic/int-ll64.h\"\n    },\n    {\n      \"bytes\": 879,\n      \"git_blob\": \"1ed06964257c384b9a8cb0df90a650d043f8f232\",\n      \"local_path\": \"tests/linux_reference/bitmap_shift_locked/include/uapi/asm-generic/int-ll64.h\",\n      \"mode\": 420,\n      \"sha256\": \"faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc\",\n      \"upstream_path\": \"include/uapi/asm-generic/int-ll64.h\"\n    },\n    {\n      \"bytes\": 248,\n      \"git_blob\": \"7ad4dd01b8bf06ea32de159e04ab96bf2396dec0\",\n      \"local_path\": \"tests/linux_reference/bitmap_shift_locked/include/uapi/asm-generic/types.h\",\n      \"mode\": 420,\n      \"sha256\": \"e768a8355242ccf2c18e629ff7cebd9cbeda19e7f6823e16f163efa02ce29d35\",\n      \"upstream_path\": \"include/uapi/asm-generic/types.h\"\n    },\n    {\n      \"bytes\": 2035,\n      \"git_blob\": \"48b933938877d95d6c2a412ed2d7b2e62ace2797\",\n      \"local_path\": \"tests/linux_reference/bitmap_shift_locked/include/uapi/linux/types.h\",\n      \"mode\": 420,\n      \"sha256\": \"f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd\",\n      \"upstream_path\": \"include/uapi/linux/types.h\"\n    },\n    {\n      \"bytes\": 1481,\n      \"git_blob\": \"8b0c754bab02562b28ac7e7a539c7652764cdbb7\",\n      \"local_path\": \"tests/linux_reference/bitmap_shift_locked/include/linux/errno.h\",\n      \"mode\": 420,\n      \"sha256\": \"e49469284a3014e6cbca27f852a75e4e540818d38b33edff7eb2c4fe8dd268c6\",\n      \"upstream_path\": \"include/linux/errno.h\"\n    },\n    {\n      \"bytes\": 23,\n      \"git_blob\": \"70f2bd34e3354bc551ae6d0481f752c642ad6a40\",\n      \"local_path\": \"tests/linux_reference/bitmap_shift_locked/include/uapi/linux/errno.h\",\n      \"mode\": 420,\n      \"sha256\": \"a47fb2f49bce0546a1e88805cec954338abb1b2ac87de042166e8e3a74b23261\",\n      \"upstream_path\": \"include/uapi/linux/errno.h\"\n    },\n    {\n      \"bytes\": 1612,\n      \"git_blob\": \"9653140bff92dd2ee5a261a66dfe6c5687c3e956\",\n      \"local_path\": \"tests/linux_reference/bitmap_shift_locked/include/uapi/asm-generic/errno-base.h\",\n      \"mode\": 420,\n      \"sha256\": \"2c148e92b8318deeb767fabd60822113e575ee664ff09a1873aed8f7a495793c\",\n      \"upstream_path\": \"include/uapi/asm-generic/errno-base.h\"\n    },\n    {\n      \"bytes\": 5826,\n      \"git_blob\": \"bd78e69e0a43f190dffb9870e9cc68d5391f2b8d\",\n      \"local_path\": \"tests/linux_reference/bitmap_shift_locked/include/uapi/asm-generic/errno.h\",\n      \"mode\": 420,\n      \"sha256\": \"66a5ad60566fdd62e41701bcfc42bfeca5e5696ad1d47d78981575e0c51622be\",\n      \"upstream_path\": \"include/uapi/asm-generic/errno.h\"\n    },\n    {\n      \"bytes\": 27989,\n      \"git_blob\": \"ed685127a1073b175f8a15352b59749b790dd8d4\",\n      \"local_path\": \"tests/linux_reference/bitmap_shift_locked/lib/bitmap.c\",\n      \"mode\": 420,\n      \"sha256\": \"6d4ec405b29e5392f5bbbc5d2314f2dd4e9a68c7aede1d0cbd6e1ed60882fa56\",\n      \"upstream_path\": \"lib/bitmap.c\"\n    }\n  ],\n  \"repository\": \"gregkh/linux\",\n  \"schema\": \"heptakernel.native-linux-bitmap-shift-v1-linux-source-lock.v1\",\n  \"scope\": \"Bounded captured-byte generic __bitmap_shift_left/right leaf, separate readonly source and mutable destination, 32/64 unsigned-long numeric profiles, both unsigned-int carriers low32; explicitly restricted off<=lim domain.\",\n  \"selected_functions\": [\n    \"__bitmap_shift_left\",\n    \"__bitmap_shift_right\",\n    \"bitmap_shift_left\",\n    \"bitmap_shift_right\"\n  ]\n}\n"
ABI_BYTES = "{\n  \"admission_order\": [\n    \"Check destination capture<=4096 bytes, then readonly source capture<=4096.\",\n    \"Normalize raw_nbits and raw_shift to unsigned-int low32.\",\n    \"If normalized nbits==0, return success without loads/stores; shift does not affect this no-access extension.\",\n    \"Reject nonzero nbits>32768 before subtract-one rounding.\",\n    \"Compute lim=ceil(nbits/W), required=lim*(W/8); check complete destination extent, then complete source extent.\",\n    \"Require off=floor(shift/W)<=lim before the first load/store. off>lim returns encoded EINVAL with both entire roots unchanged.\",\n    \"Left: shift the complete padded source integer, keeping all high tail-word bits still inside the full destination extent. Right: discard original source bits above nbits before shifting. off==lim succeeds with zero full words.\",\n    \"Write exactly the full required prefix, preserve every following destination byte and both guards, and preserve the entire captured source root.\"\n  ],\n  \"default_runtime_integrated\": false,\n  \"exact_cost\": {\n    \"C\": \"left N-floor(shift/8) when shift<8N; right ceil(nbits/8)-floor(shift/8) when shift<nbits; otherwise0\",\n    \"N\": \"required whole-word byte extent,1..4096 after admission (minimum4 or8)\",\n    \"empty\": \"16 instructions;4 blocks;0 loads/stores\",\n    \"left_all_zero\": \"47+4*N instructions;N+10 blocks;0 loads,N stores\",\n    \"left_nonzero_copy\": \"56+11*C+4*(N-C) instructions;N+10 blocks;C readonly loads,N stores\",\n    \"maximum_blocks\": 4108,\n    \"maximum_instructions\": 49223,\n    \"per_profile\": [\n      {\n        \"maximum_blocks\": 4106,\n        \"maximum_instructions\": 45112,\n        \"operation\": \"left\"\n      },\n      {\n        \"maximum_blocks\": 4108,\n        \"maximum_instructions\": 49223,\n        \"operation\": \"right\"\n      }\n    ],\n    \"right_all_zero\": \"45+4*N instructions;N+10 blocks;0 loads,N stores\",\n    \"right_nonzero_copy\": \"71+12*C+4*(N-C) instructions;N+12 blocks;C readonly loads,N stores\"\n  },\n  \"expected_metadata_bytes\": 1312,\n  \"export_count\": 4,\n  \"exports\": [\n    {\n      \"effect_mask\": 14,\n      \"effects\": [\n        \"read\",\n        \"write\",\n        \"trap\"\n      ],\n      \"metadata_contract\": 1,\n      \"name\": \"native_linux_bitmap_shift_left32_v1\",\n      \"normalization\": \"raw_shift and raw_nbits modulo 2^32 in both profiles\",\n      \"operation\": \"shift_left\",\n      \"output_argument_index\": 1,\n      \"parameter_codes\": [\n        6,\n        7,\n        1,\n        1\n      ],\n      \"parameters\": [\n        \"captured:readbuf\",\n        \"destination:mutbuf\",\n        \"raw_shift:u64\",\n        \"raw_nbits:u64\"\n      ],\n      \"result\": \"u64\",\n      \"result_code\": 1,\n      \"scalar_register_words\": 6,\n      \"unsigned_int_bits\": 32,\n      \"unsigned_long_bits\": 32\n    },\n    {\n      \"effect_mask\": 14,\n      \"effects\": [\n        \"read\",\n        \"write\",\n        \"trap\"\n      ],\n      \"metadata_contract\": 1,\n      \"name\": \"native_linux_bitmap_shift_left64_v1\",\n      \"normalization\": \"raw_shift and raw_nbits modulo 2^32 in both profiles\",\n      \"operation\": \"shift_left\",\n      \"output_argument_index\": 1,\n      \"parameter_codes\": [\n        6,\n        7,\n        1,\n        1\n      ],\n      \"parameters\": [\n        \"captured:readbuf\",\n        \"destination:mutbuf\",\n        \"raw_shift:u64\",\n        \"raw_nbits:u64\"\n      ],\n      \"result\": \"u64\",\n      \"result_code\": 1,\n      \"scalar_register_words\": 6,\n      \"unsigned_int_bits\": 32,\n      \"unsigned_long_bits\": 64\n    },\n    {\n      \"effect_mask\": 14,\n      \"effects\": [\n        \"read\",\n        \"write\",\n        \"trap\"\n      ],\n      \"metadata_contract\": 1,\n      \"name\": \"native_linux_bitmap_shift_right32_v1\",\n      \"normalization\": \"raw_shift and raw_nbits modulo 2^32 in both profiles\",\n      \"operation\": \"shift_right\",\n      \"output_argument_index\": 1,\n      \"parameter_codes\": [\n        6,\n        7,\n        1,\n        1\n      ],\n      \"parameters\": [\n        \"captured:readbuf\",\n        \"destination:mutbuf\",\n        \"raw_shift:u64\",\n        \"raw_nbits:u64\"\n      ],\n      \"result\": \"u64\",\n      \"result_code\": 1,\n      \"scalar_register_words\": 6,\n      \"unsigned_int_bits\": 32,\n      \"unsigned_long_bits\": 32\n    },\n    {\n      \"effect_mask\": 14,\n      \"effects\": [\n        \"read\",\n        \"write\",\n        \"trap\"\n      ],\n      \"metadata_contract\": 1,\n      \"name\": \"native_linux_bitmap_shift_right64_v1\",\n      \"normalization\": \"raw_shift and raw_nbits modulo 2^32 in both profiles\",\n      \"operation\": \"shift_right\",\n      \"output_argument_index\": 1,\n      \"parameter_codes\": [\n        6,\n        7,\n        1,\n        1\n      ],\n      \"parameters\": [\n        \"captured:readbuf\",\n        \"destination:mutbuf\",\n        \"raw_shift:u64\",\n        \"raw_nbits:u64\"\n      ],\n      \"result\": \"u64\",\n      \"result_code\": 1,\n      \"scalar_register_words\": 6,\n      \"unsigned_int_bits\": 32,\n      \"unsigned_long_bits\": 64\n    }\n  ],\n  \"failure_preserves_entire_output_root\": true,\n  \"full_linux_acceptance\": \"HOLD\",\n  \"import_count\": 0,\n  \"imports\": [],\n  \"input_domain\": \"Separate stable readonly source and mutable destination resident byte views, each at most4096bytes; exact full raw-u64 shift and nbits carriers. Nonzero count<=32768; complete-word extents and off<=lim safety bound.\",\n  \"linux_reference\": {\n    \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n    \"lock\": \"compatibility/native-linux-bitmap-shift-v1-linux-source-lock.json\"\n  },\n  \"linux_source_lock\": \"compatibility/native-linux-bitmap-shift-v1-linux-source-lock.json\",\n  \"metadata_contract\": 1,\n  \"output\": {\n    \"dynamic_bytes\": true,\n    \"failure_errno\": {\n      \"invalid\": -22\n    },\n    \"failure_return_u64\": {\n      \"invalid\": \"18446744073709551594\"\n    },\n    \"in_place\": false,\n    \"outside_extent\": \"Every destination byte beyond ceil(low32(nbits)/W)*(W/8), including both external guards, is unchanged.\",\n    \"success_status\": 0\n  },\n  \"preconditions\": [\n    \"The destination is exclusively borrowed for the synchronous call.\",\n    \"Source and destination have disjoint roots; readonly source bytes remain unchanged.\",\n    \"No concurrent mutation, device memory, faulting pointers, kernel state, allocation or synchronization is modeled.\"\n  ],\n  \"profile\": \"hepta.hia.program.disjoint.v1\",\n  \"qualification\": {\n    \"new_guest_boots\": 0,\n    \"new_hia_compilations\": 0,\n    \"new_library_loads\": 0,\n    \"new_native_calls\": 0,\n    \"stage\": \"unexecuted_source_candidate\"\n  },\n  \"schema\": \"heptakernel.native-linux-bitmap-shift-v1-abi.v1\",\n  \"source\": \"src/linux_bitmap_shift_v1.hepta\",\n  \"source_counts\": {\n    \"blocks\": 62,\n    \"functions\": 4,\n    \"instructions\": 352\n  },\n  \"source_identity\": {\n    \"bytes\": 23641,\n    \"git_blob\": \"238ceb0ab9612b339af359194596fa02ebc8c042\",\n    \"sha256\": \"c3cdecdc9137f782cfe2b4c615688dc500e84bf3dd58dbd376b96258f2d28667\"\n  },\n  \"source_interpreter_bounds\": {\n    \"active_frames\": 1,\n    \"block_fuel\": 8192,\n    \"blocks_per_function\": 32,\n    \"instruction_fuel\": 65536,\n    \"instructions_per_block\": 16,\n    \"max_source_bytes\": 65536,\n    \"max_source_lines\": 1024\n  },\n  \"support_notes\": [\n    \"Generic __bitmap_shift_left/right return C void; success0 and encodedEINVAL are the captured wrapper status.\",\n    \"32/64 are explicit unsigned-long numeric profiles, not proof that a32-bit nativeABI has run.\",\n    \"The public inline left small_const_nbits specialization masks its output; generic left does not. The exports intentionally model the generic dynamic-nbits path within the declared safe domain.\",\n    \"The extra off<=lim bound and cap-first zero-count no-access rule prevent out-of-extent C behaviors rather than assigning them new Linux semantics.\",\n    \"Byte-carry HIA uses one readonly load per retained source byte; independent reference uses one arbitrary-width integer operation, and source properties use per-bit selection.\",\n    \"All checked shift counts in the accepted HIA are0..8, with rounding constants2/3/5/6; source fuel65536 and block fuel8192 remain unchanged.\",\n    \"This leaf does not complete bitmap/cpumask integration, allocation, synchronization, guest boot, default runtime adoption or any privileged path.\"\n  ]\n}\n"
PUBLIC_SOURCE = "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(native_linux_bitmap_shift_left32_v1,native_linux_bitmap_shift_left64_v1,native_linux_bitmap_shift_right32_v1,native_linux_bitmap_shift_right64_v1)\nfn native_linux_bitmap_shift_left32_v1(captured:readbuf,destination:mutbuf,raw_shift:u64,raw_nbits:u64) -> (u64) effects(read,write,trap) entry(start)\nblock start(captured:readbuf,destination:mutbuf,raw_shift:u64,raw_nbits:u64)\n  st_len:usize = buffer.len(destination)\n  st_cap:usize = const() {\"value\":4096}\n  st_ok:bool = compare.le(st_len,st_cap)\n  branch st_ok capture_source(captured,destination,raw_shift,raw_nbits) invalid()\nblock capture_source(cs_s:readbuf,cs_d:mutbuf,cs_shift:u64,cs_count:u64)\n  cs_len:usize = buffer.len(cs_s)\n  cs_cap:usize = const() {\"value\":4096}\n  cs_ok:bool = compare.le(cs_len,cs_cap)\n  branch cs_ok normalize(cs_s,cs_d,cs_shift,cs_count) invalid()\nblock normalize(no_s:readbuf,no_d:mutbuf,no_shift:u64,no_count:u64)\n  no_mask:u64 = const() {\"value\":4294967295}\n  no_nbits:u64 = bit.and(no_count,no_mask)\n  no_sh:u64 = bit.and(no_shift,no_mask)\n  no_zero:u64 = const() {\"value\":0}\n  no_empty:bool = compare.eq(no_nbits,no_zero)\n  branch no_empty success() bound(no_s,no_d,no_sh,no_nbits)\nblock bound(bo_s:readbuf,bo_d:mutbuf,bo_shift:u64,bo_count:u64)\n  bo_cap:u64 = const() {\"value\":32768}\n  bo_ok:bool = compare.le(bo_count,bo_cap)\n  branch bo_ok extent(bo_s,bo_d,bo_shift,bo_count) invalid()\nblock extent(ex_s:readbuf,ex_d:mutbuf,ex_shift:u64,ex_count:u64)\n  ex_one:u64 = const() {\"value\":1}\n  ex_last:u64 = int.sub.wrap(ex_count,ex_one)\n  ex_word_log:u64 = const() {\"value\":5}\n  ex_last_word:u64 = int.shr.checked(ex_last,ex_word_log)\n  ex_words:u64 = int.add.wrap(ex_last_word,ex_one)\n  ex_byte_log:u64 = const() {\"value\":2}\n  ex_required:u64 = int.shl.checked(ex_words,ex_byte_log)\n  ex_len:usize = buffer.len(ex_d)\n  ex_len64:u64 = int.cast(ex_len) {\"mode\":\"wrap\"}\n  ex_ok:bool = compare.ge(ex_len64,ex_required)\n  branch ex_ok source_extent(ex_s,ex_d,ex_shift,ex_count,ex_words,ex_required) invalid()\nblock source_extent(se_s:readbuf,se_d:mutbuf,se_shift:u64,se_count:u64,se_words:u64,se_required:u64)\n  se_len:usize = buffer.len(se_s)\n  se_len64:u64 = int.cast(se_len) {\"mode\":\"wrap\"}\n  se_ok:bool = compare.ge(se_len64,se_required)\n  branch se_ok shift_bound(se_s,se_d,se_shift,se_count,se_words,se_required) invalid()\nblock shift_bound(sb_s:readbuf,sb_d:mutbuf,sb_shift:u64,sb_count:u64,sb_words:u64,sb_required:u64)\n  sb_word_log:u64 = const() {\"value\":5}\n  sb_off:u64 = int.shr.checked(sb_shift,sb_word_log)\n  sb_ok:bool = compare.le(sb_off,sb_words)\n  branch sb_ok configure(sb_s,sb_d,sb_shift,sb_count,sb_required) invalid()\nblock configure(cf_s:readbuf,cf_d:mutbuf,cf_shift:u64,cf_count:u64,cf_required:u64)\n  cf_three:u64 = const() {\"value\":3}\n  cf_bits:u64 = int.shl.checked(cf_required,cf_three)\n  cf_all_zero:bool = compare.ge(cf_shift,cf_bits)\n  branch cf_all_zero zero_setup(cf_d,cf_required) left_setup(cf_s,cf_d,cf_shift,cf_required)\nblock left_setup(ls_s:readbuf,ls_d:mutbuf,ls_shift:u64,ls_required:u64)\n  ls_zero:usize = const() {\"value\":0}\n  ls_one:usize = const() {\"value\":1}\n  ls_seven:u64 = const() {\"value\":7}\n  ls_three:u64 = const() {\"value\":3}\n  ls_eight:u64 = const() {\"value\":8}\n  ls_rem:u64 = bit.and(ls_shift,ls_seven)\n  ls_back:u64 = int.sub.wrap(ls_eight,ls_rem)\n  ls_off64:u64 = int.shr.checked(ls_shift,ls_three)\n  ls_off:usize = int.cast(ls_off64) {\"mode\":\"wrap\"}\n  ls_limit:usize = int.cast(ls_required) {\"mode\":\"wrap\"}\n  ls_prev:u64 = const() {\"value\":0}\n  ls_bytezero:u8 = const() {\"value\":0}\n  ls_empty:bool = compare.eq(ls_off,ls_zero)\n  branch ls_empty left_copy(ls_s,ls_d,ls_zero,ls_off,ls_limit,ls_one,ls_rem,ls_back,ls_prev) left_prefix(ls_s,ls_d,ls_zero,ls_off,ls_limit,ls_one,ls_rem,ls_back,ls_prev,ls_zero,ls_bytezero)\nblock left_prefix(lp_s:readbuf,lp_d:mutbuf,lp_src:usize,lp_dst:usize,lp_limit:usize,lp_one:usize,lp_rem:u64,lp_back:u64,lp_prev:u64,lp_at:usize,lp_zero:u8)\n  _ = buffer.store(lp_d,lp_at,lp_zero)\n  lp_next:usize = int.add.wrap(lp_at,lp_one)\n  lp_more:bool = compare.lt(lp_next,lp_dst)\n  branch lp_more left_prefix(lp_s,lp_d,lp_src,lp_dst,lp_limit,lp_one,lp_rem,lp_back,lp_prev,lp_next,lp_zero) left_copy(lp_s,lp_d,lp_src,lp_dst,lp_limit,lp_one,lp_rem,lp_back,lp_prev)\nblock left_copy(lc_s:readbuf,lc_d:mutbuf,lc_src:usize,lc_dst:usize,lc_limit:usize,lc_one:usize,lc_rem:u64,lc_back:u64,lc_prev:u64)\n  lc_byte:u8 = buffer.load(lc_s,lc_src)\n  lc_wide:u64 = int.cast(lc_byte) {\"mode\":\"wrap\"}\n  lc_lower:u64 = int.shl.checked(lc_wide,lc_rem)\n  lc_carry:u64 = int.shr.checked(lc_prev,lc_back)\n  lc_combined:u64 = bit.or(lc_lower,lc_carry)\n  lc_out:u8 = int.cast(lc_combined) {\"mode\":\"wrap\"}\n  _ = buffer.store(lc_d,lc_dst,lc_out)\n  lc_snext:usize = int.add.wrap(lc_src,lc_one)\n  lc_dnext:usize = int.add.wrap(lc_dst,lc_one)\n  lc_more:bool = compare.lt(lc_dnext,lc_limit)\n  branch lc_more left_copy(lc_s,lc_d,lc_snext,lc_dnext,lc_limit,lc_one,lc_rem,lc_back,lc_wide) success()\nblock zero_setup(zs_d:mutbuf,zs_required:u64)\n  zs_at:usize = const() {\"value\":0}\n  zs_limit:usize = int.cast(zs_required) {\"mode\":\"wrap\"}\n  zs_one:usize = const() {\"value\":1}\n  zs_byte:u8 = const() {\"value\":0}\n  jump zero_fill(zs_d,zs_at,zs_limit,zs_one,zs_byte)\nblock zero_fill(zf_d:mutbuf,zf_at:usize,zf_limit:usize,zf_one:usize,zf_byte:u8)\n  _ = buffer.store(zf_d,zf_at,zf_byte)\n  zf_next:usize = int.add.wrap(zf_at,zf_one)\n  zf_more:bool = compare.lt(zf_next,zf_limit)\n  branch zf_more zero_fill(zf_d,zf_next,zf_limit,zf_one,zf_byte) success()\nblock success()\n  success_status:u64 = const() {\"value\":0}\n  ret(success_status)\nblock invalid()\n  invalid_errno:u64 = const() {\"value\":18446744073709551594}\n  ret(invalid_errno)\nend\nfn native_linux_bitmap_shift_left64_v1(captured:readbuf,destination:mutbuf,raw_shift:u64,raw_nbits:u64) -> (u64) effects(read,write,trap) entry(start)\nblock start(captured:readbuf,destination:mutbuf,raw_shift:u64,raw_nbits:u64)\n  st_len:usize = buffer.len(destination)\n  st_cap:usize = const() {\"value\":4096}\n  st_ok:bool = compare.le(st_len,st_cap)\n  branch st_ok capture_source(captured,destination,raw_shift,raw_nbits) invalid()\nblock capture_source(cs_s:readbuf,cs_d:mutbuf,cs_shift:u64,cs_count:u64)\n  cs_len:usize = buffer.len(cs_s)\n  cs_cap:usize = const() {\"value\":4096}\n  cs_ok:bool = compare.le(cs_len,cs_cap)\n  branch cs_ok normalize(cs_s,cs_d,cs_shift,cs_count) invalid()\nblock normalize(no_s:readbuf,no_d:mutbuf,no_shift:u64,no_count:u64)\n  no_mask:u64 = const() {\"value\":4294967295}\n  no_nbits:u64 = bit.and(no_count,no_mask)\n  no_sh:u64 = bit.and(no_shift,no_mask)\n  no_zero:u64 = const() {\"value\":0}\n  no_empty:bool = compare.eq(no_nbits,no_zero)\n  branch no_empty success() bound(no_s,no_d,no_sh,no_nbits)\nblock bound(bo_s:readbuf,bo_d:mutbuf,bo_shift:u64,bo_count:u64)\n  bo_cap:u64 = const() {\"value\":32768}\n  bo_ok:bool = compare.le(bo_count,bo_cap)\n  branch bo_ok extent(bo_s,bo_d,bo_shift,bo_count) invalid()\nblock extent(ex_s:readbuf,ex_d:mutbuf,ex_shift:u64,ex_count:u64)\n  ex_one:u64 = const() {\"value\":1}\n  ex_last:u64 = int.sub.wrap(ex_count,ex_one)\n  ex_word_log:u64 = const() {\"value\":6}\n  ex_last_word:u64 = int.shr.checked(ex_last,ex_word_log)\n  ex_words:u64 = int.add.wrap(ex_last_word,ex_one)\n  ex_byte_log:u64 = const() {\"value\":3}\n  ex_required:u64 = int.shl.checked(ex_words,ex_byte_log)\n  ex_len:usize = buffer.len(ex_d)\n  ex_len64:u64 = int.cast(ex_len) {\"mode\":\"wrap\"}\n  ex_ok:bool = compare.ge(ex_len64,ex_required)\n  branch ex_ok source_extent(ex_s,ex_d,ex_shift,ex_count,ex_words,ex_required) invalid()\nblock source_extent(se_s:readbuf,se_d:mutbuf,se_shift:u64,se_count:u64,se_words:u64,se_required:u64)\n  se_len:usize = buffer.len(se_s)\n  se_len64:u64 = int.cast(se_len) {\"mode\":\"wrap\"}\n  se_ok:bool = compare.ge(se_len64,se_required)\n  branch se_ok shift_bound(se_s,se_d,se_shift,se_count,se_words,se_required) invalid()\nblock shift_bound(sb_s:readbuf,sb_d:mutbuf,sb_shift:u64,sb_count:u64,sb_words:u64,sb_required:u64)\n  sb_word_log:u64 = const() {\"value\":6}\n  sb_off:u64 = int.shr.checked(sb_shift,sb_word_log)\n  sb_ok:bool = compare.le(sb_off,sb_words)\n  branch sb_ok configure(sb_s,sb_d,sb_shift,sb_count,sb_required) invalid()\nblock configure(cf_s:readbuf,cf_d:mutbuf,cf_shift:u64,cf_count:u64,cf_required:u64)\n  cf_three:u64 = const() {\"value\":3}\n  cf_bits:u64 = int.shl.checked(cf_required,cf_three)\n  cf_all_zero:bool = compare.ge(cf_shift,cf_bits)\n  branch cf_all_zero zero_setup(cf_d,cf_required) left_setup(cf_s,cf_d,cf_shift,cf_required)\nblock left_setup(ls_s:readbuf,ls_d:mutbuf,ls_shift:u64,ls_required:u64)\n  ls_zero:usize = const() {\"value\":0}\n  ls_one:usize = const() {\"value\":1}\n  ls_seven:u64 = const() {\"value\":7}\n  ls_three:u64 = const() {\"value\":3}\n  ls_eight:u64 = const() {\"value\":8}\n  ls_rem:u64 = bit.and(ls_shift,ls_seven)\n  ls_back:u64 = int.sub.wrap(ls_eight,ls_rem)\n  ls_off64:u64 = int.shr.checked(ls_shift,ls_three)\n  ls_off:usize = int.cast(ls_off64) {\"mode\":\"wrap\"}\n  ls_limit:usize = int.cast(ls_required) {\"mode\":\"wrap\"}\n  ls_prev:u64 = const() {\"value\":0}\n  ls_bytezero:u8 = const() {\"value\":0}\n  ls_empty:bool = compare.eq(ls_off,ls_zero)\n  branch ls_empty left_copy(ls_s,ls_d,ls_zero,ls_off,ls_limit,ls_one,ls_rem,ls_back,ls_prev) left_prefix(ls_s,ls_d,ls_zero,ls_off,ls_limit,ls_one,ls_rem,ls_back,ls_prev,ls_zero,ls_bytezero)\nblock left_prefix(lp_s:readbuf,lp_d:mutbuf,lp_src:usize,lp_dst:usize,lp_limit:usize,lp_one:usize,lp_rem:u64,lp_back:u64,lp_prev:u64,lp_at:usize,lp_zero:u8)\n  _ = buffer.store(lp_d,lp_at,lp_zero)\n  lp_next:usize = int.add.wrap(lp_at,lp_one)\n  lp_more:bool = compare.lt(lp_next,lp_dst)\n  branch lp_more left_prefix(lp_s,lp_d,lp_src,lp_dst,lp_limit,lp_one,lp_rem,lp_back,lp_prev,lp_next,lp_zero) left_copy(lp_s,lp_d,lp_src,lp_dst,lp_limit,lp_one,lp_rem,lp_back,lp_prev)\nblock left_copy(lc_s:readbuf,lc_d:mutbuf,lc_src:usize,lc_dst:usize,lc_limit:usize,lc_one:usize,lc_rem:u64,lc_back:u64,lc_prev:u64)\n  lc_byte:u8 = buffer.load(lc_s,lc_src)\n  lc_wide:u64 = int.cast(lc_byte) {\"mode\":\"wrap\"}\n  lc_lower:u64 = int.shl.checked(lc_wide,lc_rem)\n  lc_carry:u64 = int.shr.checked(lc_prev,lc_back)\n  lc_combined:u64 = bit.or(lc_lower,lc_carry)\n  lc_out:u8 = int.cast(lc_combined) {\"mode\":\"wrap\"}\n  _ = buffer.store(lc_d,lc_dst,lc_out)\n  lc_snext:usize = int.add.wrap(lc_src,lc_one)\n  lc_dnext:usize = int.add.wrap(lc_dst,lc_one)\n  lc_more:bool = compare.lt(lc_dnext,lc_limit)\n  branch lc_more left_copy(lc_s,lc_d,lc_snext,lc_dnext,lc_limit,lc_one,lc_rem,lc_back,lc_wide) success()\nblock zero_setup(zs_d:mutbuf,zs_required:u64)\n  zs_at:usize = const() {\"value\":0}\n  zs_limit:usize = int.cast(zs_required) {\"mode\":\"wrap\"}\n  zs_one:usize = const() {\"value\":1}\n  zs_byte:u8 = const() {\"value\":0}\n  jump zero_fill(zs_d,zs_at,zs_limit,zs_one,zs_byte)\nblock zero_fill(zf_d:mutbuf,zf_at:usize,zf_limit:usize,zf_one:usize,zf_byte:u8)\n  _ = buffer.store(zf_d,zf_at,zf_byte)\n  zf_next:usize = int.add.wrap(zf_at,zf_one)\n  zf_more:bool = compare.lt(zf_next,zf_limit)\n  branch zf_more zero_fill(zf_d,zf_next,zf_limit,zf_one,zf_byte) success()\nblock success()\n  success_status:u64 = const() {\"value\":0}\n  ret(success_status)\nblock invalid()\n  invalid_errno:u64 = const() {\"value\":18446744073709551594}\n  ret(invalid_errno)\nend\nfn native_linux_bitmap_shift_right32_v1(captured:readbuf,destination:mutbuf,raw_shift:u64,raw_nbits:u64) -> (u64) effects(read,write,trap) entry(start)\nblock start(captured:readbuf,destination:mutbuf,raw_shift:u64,raw_nbits:u64)\n  st_len:usize = buffer.len(destination)\n  st_cap:usize = const() {\"value\":4096}\n  st_ok:bool = compare.le(st_len,st_cap)\n  branch st_ok capture_source(captured,destination,raw_shift,raw_nbits) invalid()\nblock capture_source(cs_s:readbuf,cs_d:mutbuf,cs_shift:u64,cs_count:u64)\n  cs_len:usize = buffer.len(cs_s)\n  cs_cap:usize = const() {\"value\":4096}\n  cs_ok:bool = compare.le(cs_len,cs_cap)\n  branch cs_ok normalize(cs_s,cs_d,cs_shift,cs_count) invalid()\nblock normalize(no_s:readbuf,no_d:mutbuf,no_shift:u64,no_count:u64)\n  no_mask:u64 = const() {\"value\":4294967295}\n  no_nbits:u64 = bit.and(no_count,no_mask)\n  no_sh:u64 = bit.and(no_shift,no_mask)\n  no_zero:u64 = const() {\"value\":0}\n  no_empty:bool = compare.eq(no_nbits,no_zero)\n  branch no_empty success() bound(no_s,no_d,no_sh,no_nbits)\nblock bound(bo_s:readbuf,bo_d:mutbuf,bo_shift:u64,bo_count:u64)\n  bo_cap:u64 = const() {\"value\":32768}\n  bo_ok:bool = compare.le(bo_count,bo_cap)\n  branch bo_ok extent(bo_s,bo_d,bo_shift,bo_count) invalid()\nblock extent(ex_s:readbuf,ex_d:mutbuf,ex_shift:u64,ex_count:u64)\n  ex_one:u64 = const() {\"value\":1}\n  ex_last:u64 = int.sub.wrap(ex_count,ex_one)\n  ex_word_log:u64 = const() {\"value\":5}\n  ex_last_word:u64 = int.shr.checked(ex_last,ex_word_log)\n  ex_words:u64 = int.add.wrap(ex_last_word,ex_one)\n  ex_byte_log:u64 = const() {\"value\":2}\n  ex_required:u64 = int.shl.checked(ex_words,ex_byte_log)\n  ex_len:usize = buffer.len(ex_d)\n  ex_len64:u64 = int.cast(ex_len) {\"mode\":\"wrap\"}\n  ex_ok:bool = compare.ge(ex_len64,ex_required)\n  branch ex_ok source_extent(ex_s,ex_d,ex_shift,ex_count,ex_words,ex_required) invalid()\nblock source_extent(se_s:readbuf,se_d:mutbuf,se_shift:u64,se_count:u64,se_words:u64,se_required:u64)\n  se_len:usize = buffer.len(se_s)\n  se_len64:u64 = int.cast(se_len) {\"mode\":\"wrap\"}\n  se_ok:bool = compare.ge(se_len64,se_required)\n  branch se_ok shift_bound(se_s,se_d,se_shift,se_count,se_words,se_required) invalid()\nblock shift_bound(sb_s:readbuf,sb_d:mutbuf,sb_shift:u64,sb_count:u64,sb_words:u64,sb_required:u64)\n  sb_word_log:u64 = const() {\"value\":5}\n  sb_off:u64 = int.shr.checked(sb_shift,sb_word_log)\n  sb_ok:bool = compare.le(sb_off,sb_words)\n  branch sb_ok configure(sb_s,sb_d,sb_shift,sb_count,sb_required) invalid()\nblock configure(cf_s:readbuf,cf_d:mutbuf,cf_shift:u64,cf_count:u64,cf_required:u64)\n  cf_all_zero:bool = compare.ge(cf_shift,cf_count)\n  branch cf_all_zero zero_setup(cf_d,cf_required) right_setup(cf_s,cf_d,cf_shift,cf_count,cf_required)\nblock right_setup(rs_s:readbuf,rs_d:mutbuf,rs_shift:u64,rs_count:u64,rs_required:u64)\n  rs_seven:u64 = const() {\"value\":7}\n  rs_three:u64 = const() {\"value\":3}\n  rs_eight:u64 = const() {\"value\":8}\n  rs_one64:u64 = const() {\"value\":1}\n  rs_valid_plus:u64 = int.add.wrap(rs_count,rs_seven)\n  rs_valid64:u64 = int.shr.checked(rs_valid_plus,rs_three)\n  rs_offset64:u64 = int.shr.checked(rs_shift,rs_three)\n  rs_last64:u64 = int.sub.wrap(rs_valid64,rs_one64)\n  rs_copy64:u64 = int.sub.wrap(rs_valid64,rs_offset64)\n  rs_last_dst64:u64 = int.sub.wrap(rs_copy64,rs_one64)\n  rs_rem:u64 = bit.and(rs_shift,rs_seven)\n  rs_back:u64 = int.sub.wrap(rs_eight,rs_rem)\n  jump right_mask(rs_s,rs_d,rs_count,rs_required,rs_last64,rs_last_dst64,rs_copy64,rs_rem,rs_back)\nblock right_mask(rm_s:readbuf,rm_d:mutbuf,rm_count:u64,rm_required:u64,rm_slast:u64,rm_dlast:u64,rm_copy:u64,rm_rem:u64,rm_back:u64)\n  rm_seven:u64 = const() {\"value\":7}\n  rm_one64:u64 = const() {\"value\":1}\n  rm_lastbit:u64 = int.sub.wrap(rm_count,rm_one64)\n  rm_tailbits:u64 = bit.and(rm_lastbit,rm_seven)\n  rm_pad:u64 = int.sub.wrap(rm_seven,rm_tailbits)\n  rm_fullmask:u64 = const() {\"value\":255}\n  rm_firstmask:u64 = int.shr.checked(rm_fullmask,rm_pad)\n  rm_src:usize = int.cast(rm_slast) {\"mode\":\"wrap\"}\n  rm_dst:usize = int.cast(rm_dlast) {\"mode\":\"wrap\"}\n  rm_fill:usize = int.cast(rm_copy) {\"mode\":\"wrap\"}\n  rm_limit:usize = int.cast(rm_required) {\"mode\":\"wrap\"}\n  rm_one:usize = const() {\"value\":1}\n  rm_zero:usize = const() {\"value\":0}\n  rm_prev:u64 = const() {\"value\":0}\n  jump right_copy(rm_s,rm_d,rm_src,rm_dst,rm_fill,rm_limit,rm_one,rm_zero,rm_rem,rm_back,rm_prev,rm_firstmask,rm_fullmask)\nblock right_copy(rc_s:readbuf,rc_d:mutbuf,rc_src:usize,rc_dst:usize,rc_fill:usize,rc_limit:usize,rc_one:usize,rc_zero:usize,rc_rem:u64,rc_back:u64,rc_prev:u64,rc_mask:u64,rc_fullmask:u64)\n  rc_byte:u8 = buffer.load(rc_s,rc_src)\n  rc_wide:u64 = int.cast(rc_byte) {\"mode\":\"wrap\"}\n  rc_masked:u64 = bit.and(rc_wide,rc_mask)\n  rc_lower:u64 = int.shr.checked(rc_masked,rc_rem)\n  rc_carry:u64 = int.shl.checked(rc_prev,rc_back)\n  rc_combined:u64 = bit.or(rc_lower,rc_carry)\n  rc_out:u8 = int.cast(rc_combined) {\"mode\":\"wrap\"}\n  _ = buffer.store(rc_d,rc_dst,rc_out)\n  rc_snext:usize = int.sub.wrap(rc_src,rc_one)\n  rc_dnext:usize = int.sub.wrap(rc_dst,rc_one)\n  rc_more:bool = compare.ne(rc_dst,rc_zero)\n  branch rc_more right_copy(rc_s,rc_d,rc_snext,rc_dnext,rc_fill,rc_limit,rc_one,rc_zero,rc_rem,rc_back,rc_masked,rc_fullmask,rc_fullmask) right_tail(rc_d,rc_fill,rc_limit,rc_one)\nblock right_tail(rt_d:mutbuf,rt_fill:usize,rt_limit:usize,rt_one:usize)\n  rt_zero:u8 = const() {\"value\":0}\n  rt_done:bool = compare.eq(rt_fill,rt_limit)\n  branch rt_done success() zero_fill(rt_d,rt_fill,rt_limit,rt_one,rt_zero)\nblock zero_setup(zs_d:mutbuf,zs_required:u64)\n  zs_at:usize = const() {\"value\":0}\n  zs_limit:usize = int.cast(zs_required) {\"mode\":\"wrap\"}\n  zs_one:usize = const() {\"value\":1}\n  zs_byte:u8 = const() {\"value\":0}\n  jump zero_fill(zs_d,zs_at,zs_limit,zs_one,zs_byte)\nblock zero_fill(zf_d:mutbuf,zf_at:usize,zf_limit:usize,zf_one:usize,zf_byte:u8)\n  _ = buffer.store(zf_d,zf_at,zf_byte)\n  zf_next:usize = int.add.wrap(zf_at,zf_one)\n  zf_more:bool = compare.lt(zf_next,zf_limit)\n  branch zf_more zero_fill(zf_d,zf_next,zf_limit,zf_one,zf_byte) success()\nblock success()\n  success_status:u64 = const() {\"value\":0}\n  ret(success_status)\nblock invalid()\n  invalid_errno:u64 = const() {\"value\":18446744073709551594}\n  ret(invalid_errno)\nend\nfn native_linux_bitmap_shift_right64_v1(captured:readbuf,destination:mutbuf,raw_shift:u64,raw_nbits:u64) -> (u64) effects(read,write,trap) entry(start)\nblock start(captured:readbuf,destination:mutbuf,raw_shift:u64,raw_nbits:u64)\n  st_len:usize = buffer.len(destination)\n  st_cap:usize = const() {\"value\":4096}\n  st_ok:bool = compare.le(st_len,st_cap)\n  branch st_ok capture_source(captured,destination,raw_shift,raw_nbits) invalid()\nblock capture_source(cs_s:readbuf,cs_d:mutbuf,cs_shift:u64,cs_count:u64)\n  cs_len:usize = buffer.len(cs_s)\n  cs_cap:usize = const() {\"value\":4096}\n  cs_ok:bool = compare.le(cs_len,cs_cap)\n  branch cs_ok normalize(cs_s,cs_d,cs_shift,cs_count) invalid()\nblock normalize(no_s:readbuf,no_d:mutbuf,no_shift:u64,no_count:u64)\n  no_mask:u64 = const() {\"value\":4294967295}\n  no_nbits:u64 = bit.and(no_count,no_mask)\n  no_sh:u64 = bit.and(no_shift,no_mask)\n  no_zero:u64 = const() {\"value\":0}\n  no_empty:bool = compare.eq(no_nbits,no_zero)\n  branch no_empty success() bound(no_s,no_d,no_sh,no_nbits)\nblock bound(bo_s:readbuf,bo_d:mutbuf,bo_shift:u64,bo_count:u64)\n  bo_cap:u64 = const() {\"value\":32768}\n  bo_ok:bool = compare.le(bo_count,bo_cap)\n  branch bo_ok extent(bo_s,bo_d,bo_shift,bo_count) invalid()\nblock extent(ex_s:readbuf,ex_d:mutbuf,ex_shift:u64,ex_count:u64)\n  ex_one:u64 = const() {\"value\":1}\n  ex_last:u64 = int.sub.wrap(ex_count,ex_one)\n  ex_word_log:u64 = const() {\"value\":6}\n  ex_last_word:u64 = int.shr.checked(ex_last,ex_word_log)\n  ex_words:u64 = int.add.wrap(ex_last_word,ex_one)\n  ex_byte_log:u64 = const() {\"value\":3}\n  ex_required:u64 = int.shl.checked(ex_words,ex_byte_log)\n  ex_len:usize = buffer.len(ex_d)\n  ex_len64:u64 = int.cast(ex_len) {\"mode\":\"wrap\"}\n  ex_ok:bool = compare.ge(ex_len64,ex_required)\n  branch ex_ok source_extent(ex_s,ex_d,ex_shift,ex_count,ex_words,ex_required) invalid()\nblock source_extent(se_s:readbuf,se_d:mutbuf,se_shift:u64,se_count:u64,se_words:u64,se_required:u64)\n  se_len:usize = buffer.len(se_s)\n  se_len64:u64 = int.cast(se_len) {\"mode\":\"wrap\"}\n  se_ok:bool = compare.ge(se_len64,se_required)\n  branch se_ok shift_bound(se_s,se_d,se_shift,se_count,se_words,se_required) invalid()\nblock shift_bound(sb_s:readbuf,sb_d:mutbuf,sb_shift:u64,sb_count:u64,sb_words:u64,sb_required:u64)\n  sb_word_log:u64 = const() {\"value\":6}\n  sb_off:u64 = int.shr.checked(sb_shift,sb_word_log)\n  sb_ok:bool = compare.le(sb_off,sb_words)\n  branch sb_ok configure(sb_s,sb_d,sb_shift,sb_count,sb_required) invalid()\nblock configure(cf_s:readbuf,cf_d:mutbuf,cf_shift:u64,cf_count:u64,cf_required:u64)\n  cf_all_zero:bool = compare.ge(cf_shift,cf_count)\n  branch cf_all_zero zero_setup(cf_d,cf_required) right_setup(cf_s,cf_d,cf_shift,cf_count,cf_required)\nblock right_setup(rs_s:readbuf,rs_d:mutbuf,rs_shift:u64,rs_count:u64,rs_required:u64)\n  rs_seven:u64 = const() {\"value\":7}\n  rs_three:u64 = const() {\"value\":3}\n  rs_eight:u64 = const() {\"value\":8}\n  rs_one64:u64 = const() {\"value\":1}\n  rs_valid_plus:u64 = int.add.wrap(rs_count,rs_seven)\n  rs_valid64:u64 = int.shr.checked(rs_valid_plus,rs_three)\n  rs_offset64:u64 = int.shr.checked(rs_shift,rs_three)\n  rs_last64:u64 = int.sub.wrap(rs_valid64,rs_one64)\n  rs_copy64:u64 = int.sub.wrap(rs_valid64,rs_offset64)\n  rs_last_dst64:u64 = int.sub.wrap(rs_copy64,rs_one64)\n  rs_rem:u64 = bit.and(rs_shift,rs_seven)\n  rs_back:u64 = int.sub.wrap(rs_eight,rs_rem)\n  jump right_mask(rs_s,rs_d,rs_count,rs_required,rs_last64,rs_last_dst64,rs_copy64,rs_rem,rs_back)\nblock right_mask(rm_s:readbuf,rm_d:mutbuf,rm_count:u64,rm_required:u64,rm_slast:u64,rm_dlast:u64,rm_copy:u64,rm_rem:u64,rm_back:u64)\n  rm_seven:u64 = const() {\"value\":7}\n  rm_one64:u64 = const() {\"value\":1}\n  rm_lastbit:u64 = int.sub.wrap(rm_count,rm_one64)\n  rm_tailbits:u64 = bit.and(rm_lastbit,rm_seven)\n  rm_pad:u64 = int.sub.wrap(rm_seven,rm_tailbits)\n  rm_fullmask:u64 = const() {\"value\":255}\n  rm_firstmask:u64 = int.shr.checked(rm_fullmask,rm_pad)\n  rm_src:usize = int.cast(rm_slast) {\"mode\":\"wrap\"}\n  rm_dst:usize = int.cast(rm_dlast) {\"mode\":\"wrap\"}\n  rm_fill:usize = int.cast(rm_copy) {\"mode\":\"wrap\"}\n  rm_limit:usize = int.cast(rm_required) {\"mode\":\"wrap\"}\n  rm_one:usize = const() {\"value\":1}\n  rm_zero:usize = const() {\"value\":0}\n  rm_prev:u64 = const() {\"value\":0}\n  jump right_copy(rm_s,rm_d,rm_src,rm_dst,rm_fill,rm_limit,rm_one,rm_zero,rm_rem,rm_back,rm_prev,rm_firstmask,rm_fullmask)\nblock right_copy(rc_s:readbuf,rc_d:mutbuf,rc_src:usize,rc_dst:usize,rc_fill:usize,rc_limit:usize,rc_one:usize,rc_zero:usize,rc_rem:u64,rc_back:u64,rc_prev:u64,rc_mask:u64,rc_fullmask:u64)\n  rc_byte:u8 = buffer.load(rc_s,rc_src)\n  rc_wide:u64 = int.cast(rc_byte) {\"mode\":\"wrap\"}\n  rc_masked:u64 = bit.and(rc_wide,rc_mask)\n  rc_lower:u64 = int.shr.checked(rc_masked,rc_rem)\n  rc_carry:u64 = int.shl.checked(rc_prev,rc_back)\n  rc_combined:u64 = bit.or(rc_lower,rc_carry)\n  rc_out:u8 = int.cast(rc_combined) {\"mode\":\"wrap\"}\n  _ = buffer.store(rc_d,rc_dst,rc_out)\n  rc_snext:usize = int.sub.wrap(rc_src,rc_one)\n  rc_dnext:usize = int.sub.wrap(rc_dst,rc_one)\n  rc_more:bool = compare.ne(rc_dst,rc_zero)\n  branch rc_more right_copy(rc_s,rc_d,rc_snext,rc_dnext,rc_fill,rc_limit,rc_one,rc_zero,rc_rem,rc_back,rc_masked,rc_fullmask,rc_fullmask) right_tail(rc_d,rc_fill,rc_limit,rc_one)\nblock right_tail(rt_d:mutbuf,rt_fill:usize,rt_limit:usize,rt_one:usize)\n  rt_zero:u8 = const() {\"value\":0}\n  rt_done:bool = compare.eq(rt_fill,rt_limit)\n  branch rt_done success() zero_fill(rt_d,rt_fill,rt_limit,rt_one,rt_zero)\nblock zero_setup(zs_d:mutbuf,zs_required:u64)\n  zs_at:usize = const() {\"value\":0}\n  zs_limit:usize = int.cast(zs_required) {\"mode\":\"wrap\"}\n  zs_one:usize = const() {\"value\":1}\n  zs_byte:u8 = const() {\"value\":0}\n  jump zero_fill(zs_d,zs_at,zs_limit,zs_one,zs_byte)\nblock zero_fill(zf_d:mutbuf,zf_at:usize,zf_limit:usize,zf_one:usize,zf_byte:u8)\n  _ = buffer.store(zf_d,zf_at,zf_byte)\n  zf_next:usize = int.add.wrap(zf_at,zf_one)\n  zf_more:bool = compare.lt(zf_next,zf_limit)\n  branch zf_more zero_fill(zf_d,zf_next,zf_limit,zf_one,zf_byte) success()\nblock success()\n  success_status:u64 = const() {\"value\":0}\n  ret(success_status)\nblock invalid()\n  invalid_errno:u64 = const() {\"value\":18446744073709551594}\n  ret(invalid_errno)\nend\n"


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
    require(active is None and tuple(functions) == EXPORTS, "exact four-function scope")
    counts = {"functions": len(functions),
              "blocks": sum(line.startswith("block ") for line in text.splitlines()),
              "instructions": sum(line.startswith("  ") for line in text.splitlines())}
    require(counts == {"functions": 4, "blocks": 62, "instructions": 352},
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
