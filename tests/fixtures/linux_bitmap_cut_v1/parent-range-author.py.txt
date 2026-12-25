#!/usr/bin/env python3
"""Deterministic bounded Linux bitmap-range HIA and ABI author; no machine execution."""
import argparse
import hashlib
import json
import re
import stat
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = "src/linux_bitmap_range_v1.hepta"
ABI = "compatibility/native-linux-bitmap-range-v1-abi.json"
LINUX_LOCK = "compatibility/native-linux-bitmap-range-v1-linux-source-lock.json"
EXPORTS = ("native_linux_bitmap_set32_v1","native_linux_bitmap_clear32_v1","native_linux_bitmap_set64_v1","native_linux_bitmap_clear64_v1",)
CORE_PATHS = (
    SOURCE, ABI, LINUX_LOCK, "tools/author_linux_bitmap_range_v1.py",
    "tests/linux_bitmap_range_v1_reference.py", "tests/linux_bitmap_range_v1_cases.py",
    "tests/linux_bitmap_range_v1_text.py", "tests/test_linux_bitmap_range_v1.py",
    "docs/native-linux-bitmap-range-v1.md",
    "tests/fixtures/linux_bitmap_range_v1/author-whole-inverse.json",
    "tests/fixtures/linux_bitmap_range_v1/controls-whole-inverse.json",
)

PINS = json.loads(r'''[
  {
    "bytes": 31839,
    "git_blob": "7df1573a409c3c4959d119c337672965e27d5102",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_range_locked/include/linux/bitmap.h",
    "sha256": "394f0003abc46eae306b4eaacf1467aaa5afed74618b2585945a5848f822d38f"
  },
  {
    "bytes": 2901,
    "git_blob": "b7509f15718e620d5508040e84c456c9ce96618f",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_range_locked/include/linux/bits.h",
    "sha256": "6a9733a90bf9287535cbe4b5da6362d7107c1fc505bf2b24186ac3c7f514a77c"
  },
  {
    "bytes": 10494,
    "git_blob": "657eab2725ceff50516fd807458620c5ea5a1b86",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_range_locked/include/linux/bitops.h",
    "sha256": "fdee528a2e2a17a568d305dd40cfa6f1bea510e155a0ed32df53bfda47a45209"
  },
  {
    "bytes": 11342,
    "git_blob": "c2ce213f2b9bf66960fe9ad9884b312875389db2",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_range_locked/arch/x86/include/asm/bitops.h",
    "sha256": "90f9020b5b66d4d042cee0ed601133d77b27878fb2c839e8fe79fc36e58d7008"
  },
  {
    "bytes": 321,
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_range_locked/arch/x86/include/uapi/asm/bitsperlong.h",
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43"
  },
  {
    "bytes": 1466,
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_range_locked/include/asm-generic/bitsperlong.h",
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b"
  },
  {
    "bytes": 1107,
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_range_locked/include/uapi/asm-generic/bitsperlong.h",
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6"
  },
  {
    "bytes": 863,
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_range_locked/include/asm-generic/int-ll64.h",
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a"
  },
  {
    "bytes": 879,
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_range_locked/include/uapi/asm-generic/int-ll64.h",
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc"
  },
  {
    "bytes": 248,
    "git_blob": "7ad4dd01b8bf06ea32de159e04ab96bf2396dec0",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_range_locked/include/uapi/asm-generic/types.h",
    "sha256": "e768a8355242ccf2c18e629ff7cebd9cbeda19e7f6823e16f163efa02ce29d35"
  },
  {
    "bytes": 7039,
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_range_locked/include/linux/types.h",
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6"
  },
  {
    "bytes": 2035,
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_range_locked/include/uapi/linux/types.h",
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd"
  },
  {
    "bytes": 1481,
    "git_blob": "8b0c754bab02562b28ac7e7a539c7652764cdbb7",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_range_locked/include/linux/errno.h",
    "sha256": "e49469284a3014e6cbca27f852a75e4e540818d38b33edff7eb2c4fe8dd268c6"
  },
  {
    "bytes": 23,
    "git_blob": "70f2bd34e3354bc551ae6d0481f752c642ad6a40",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_range_locked/include/uapi/linux/errno.h",
    "sha256": "a47fb2f49bce0546a1e88805cec954338abb1b2ac87de042166e8e3a74b23261"
  },
  {
    "bytes": 1612,
    "git_blob": "9653140bff92dd2ee5a261a66dfe6c5687c3e956",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_range_locked/include/uapi/asm-generic/errno-base.h",
    "sha256": "2c148e92b8318deeb767fabd60822113e575ee664ff09a1873aed8f7a495793c"
  },
  {
    "bytes": 5826,
    "git_blob": "bd78e69e0a43f190dffb9870e9cc68d5391f2b8d",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_range_locked/include/uapi/asm-generic/errno.h",
    "sha256": "66a5ad60566fdd62e41701bcfc42bfeca5e5696ad1d47d78981575e0c51622be"
  },
  {
    "bytes": 20051,
    "git_blob": "a8cb6319b4fb7cffea42067464e4de817f8c3761",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_range_locked/include/linux/overflow.h",
    "sha256": "2fe83917dd2718dec8a52c5eb0bb20b4e4bf6e2b2588c9e1a4d36c8a7d97dd3d"
  },
  {
    "bytes": 209,
    "git_blob": "388b212088ea6a38383918d9d46b82321b11c3d3",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_range_locked/include/vdso/bits.h",
    "sha256": "ef5190bae70874421bd1cd564885f483787203cb65485af5104d57991238538b"
  },
  {
    "bytes": 459,
    "git_blob": "a04afef9efca42f062e142fcb33f5d267512b1e5",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_range_locked/include/uapi/linux/bits.h",
    "sha256": "384a342b436c974782d101b5ba6e43d35c23d93de0f6530b22b513d46ff094e8"
  },
  {
    "bytes": 27989,
    "git_blob": "ed685127a1073b175f8a15352b59749b790dd8d4",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_range_locked/lib/bitmap.c",
    "sha256": "6d4ec405b29e5392f5bbbc5d2314f2dd4e9a68c7aede1d0cbd6e1ed60882fa56"
  },
  {
    "bytes": 701,
    "git_blob": "71f8d54a5195e919bb51e3311df3150b087fbacd",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_range_locked/include/asm-generic/bitops/non-atomic.h",
    "sha256": "63fe3d20abd80251f1377a20dd4d6701ea57895070bf3e4d34101db28faec20c"
  },
  {
    "bytes": 5310,
    "git_blob": "564a8c675d85898a601e889ab471880ef70c8068",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_range_locked/include/asm-generic/bitops/generic-non-atomic.h",
    "sha256": "2a8c37f42a26734a4313527789c6ad5b0e3437558820456b3e64c08f497b5e80"
  },
  {
    "bytes": 588,
    "git_blob": "0ddc78dfc358bece4d4f6a40036e0e11e73684b5",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_range_locked/include/asm-generic/bitops/non-instrumented-non-atomic.h",
    "sha256": "67efd9982f1951fd1f7b7edbc96f3078e9298b135317df27a7ba64fbc3ef06d0"
  },
  {
    "bytes": 4863,
    "git_blob": "2b238b161a6206e6702a34523ee4043d7dd65d96",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_range_locked/include/asm-generic/bitops/instrumented-non-atomic.h",
    "sha256": "d11acfb0ed2115e39ec54a926e9b7766f4bddfd0679d06eccce47260cc0a0547"
  },
  {
    "bytes": 100,
    "git_blob": "81b8aae5a8559c9fabf0665c48d8e8659db4f239",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_range_locked/include/linux/const.h",
    "sha256": "17aaf8663019f1988881952a031fa12aefa9127af9ea1d546202af632b2f0adf"
  },
  {
    "bytes": 2185,
    "git_blob": "565f309b9df8b158b8c5f91ccec25b55e957480d",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_range_locked/include/uapi/linux/const.h",
    "sha256": "806c87c44e0a1a267b996c669ef36faeec94fee46bc4513f0d332d2169718855"
  },
  {
    "bytes": 4436,
    "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f",
    "mode": 420,
    "path": "compatibility/hia-link-disjoint-toolchain-lock.json",
    "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04"
  },
  {
    "bytes": 17701,
    "git_blob": "ebb3709c44e5245bb4cbdc3f88d75831c71b10e0",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_range_v1/typed-parent.py.txt",
    "sha256": "a100af28f87ccd15d043aada50c03d3a5bbf01ce9d77aecbcb2c718fd458b2d7"
  },
  {
    "bytes": 80934,
    "git_blob": "1dc1da1dd1646145a152cbe8f6e99965c7aebef4",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_range_v1/author-parent.py.txt",
    "sha256": "8e1d93b2e17463bd38aa8bcf6dde7080df5c62db4c6cf580281c1c25deb02a87"
  },
  {
    "bytes": 61021,
    "git_blob": "88109d994ce763d4639d1d863c86dac6ee1b0cca",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_range_v1/controls-parent.py.txt",
    "sha256": "48c0290c0d0c3d0982d2e3299fe8b2086a612f1fa7a9adf44600b540fef6809b"
  },
  {
    "bytes": 15246,
    "git_blob": "913cb4fb8f7071f01b1bd12624138c842d5fb5f3",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_range_v1/literal-goldens.py.txt",
    "sha256": "60f7be5acd3091ebd83bb96afaf239425e57a8c23b90010c0f20fafebb38306a"
  },
  {
    "bytes": 4328,
    "git_blob": "f32981034526552d53e551b40a378c3e24a7c588",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_range_v1/typed-whole-inverse.json",
    "sha256": "9efddd8f3c822e8681a43e09a4830704743300490af98e9e699fb39aa2ac95c3"
  }
]''')
LINUX_LOCK_BYTES = "{\n  \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n  \"definitions\": [\n    {\n      \"bytes\": 497,\n      \"first_line\": 373,\n      \"git_blob\": \"689f268722c25f88d0aaa2c33f61e0628313cad3\",\n      \"mode\": 420,\n      \"sha256\": \"f0cf0c2dd8c03d39b094f7940f361e3439db203dc097451ca7b55105f7053606\",\n      \"text\": \"void __bitmap_set(unsigned long *map, unsigned int start, int len)\\n{\\n\\tunsigned long *p = map + BIT_WORD(start);\\n\\tconst unsigned int size = start + len;\\n\\tint bits_to_set = BITS_PER_LONG - (start % BITS_PER_LONG);\\n\\tunsigned long mask_to_set = BITMAP_FIRST_WORD_MASK(start);\\n\\n\\twhile (len - bits_to_set >= 0) {\\n\\t\\t*p |= mask_to_set;\\n\\t\\tlen -= bits_to_set;\\n\\t\\tbits_to_set = BITS_PER_LONG;\\n\\t\\tmask_to_set = ~0UL;\\n\\t\\tp++;\\n\\t}\\n\\tif (len) {\\n\\t\\tmask_to_set &= BITMAP_LAST_WORD_MASK(size);\\n\\t\\t*p |= mask_to_set;\\n\\t}\\n}\\n\",\n      \"upstream_path\": \"lib/bitmap.c\"\n    },\n    {\n      \"bytes\": 519,\n      \"first_line\": 394,\n      \"git_blob\": \"e3c949aa22da149575fffab72d3d6882fecbad07\",\n      \"mode\": 420,\n      \"sha256\": \"2dd7977b5955f888665265a71c566539631e5788c9ce9c678a3698b7ec6a5f15\",\n      \"text\": \"void __bitmap_clear(unsigned long *map, unsigned int start, int len)\\n{\\n\\tunsigned long *p = map + BIT_WORD(start);\\n\\tconst unsigned int size = start + len;\\n\\tint bits_to_clear = BITS_PER_LONG - (start % BITS_PER_LONG);\\n\\tunsigned long mask_to_clear = BITMAP_FIRST_WORD_MASK(start);\\n\\n\\twhile (len - bits_to_clear >= 0) {\\n\\t\\t*p &= ~mask_to_clear;\\n\\t\\tlen -= bits_to_clear;\\n\\t\\tbits_to_clear = BITS_PER_LONG;\\n\\t\\tmask_to_clear = ~0UL;\\n\\t\\tp++;\\n\\t}\\n\\tif (len) {\\n\\t\\tmask_to_clear &= BITMAP_LAST_WORD_MASK(size);\\n\\t\\t*p &= ~mask_to_clear;\\n\\t}\\n}\\n\",\n      \"upstream_path\": \"lib/bitmap.c\"\n    },\n    {\n      \"bytes\": 559,\n      \"first_line\": 533,\n      \"git_blob\": \"110c66a60e30c67a7924f978c1236a74fed9454f\",\n      \"mode\": 420,\n      \"sha256\": \"f242017e388c1dbee508ee244cc787213b7617a2a223305800224460233570b9\",\n      \"text\": \"static __always_inline\\nvoid bitmap_set(unsigned long *map, unsigned int start, unsigned int nbits)\\n{\\n\\tif (__builtin_constant_p(nbits) && nbits == 1)\\n\\t\\t__set_bit(start, map);\\n\\telse if (small_const_nbits(start + nbits))\\n\\t\\t*map |= GENMASK(start + nbits - 1, start);\\n\\telse if (__builtin_constant_p(start & BITMAP_MEM_MASK) &&\\n\\t\\t IS_ALIGNED(start, BITMAP_MEM_ALIGNMENT) &&\\n\\t\\t __builtin_constant_p(nbits & BITMAP_MEM_MASK) &&\\n\\t\\t IS_ALIGNED(nbits, BITMAP_MEM_ALIGNMENT))\\n\\t\\tmemset((char *)map + start / 8, 0xff, nbits / 8);\\n\\telse\\n\\t\\t__bitmap_set(map, start, nbits);\\n}\\n\",\n      \"upstream_path\": \"include/linux/bitmap.h\"\n    },\n    {\n      \"bytes\": 563,\n      \"first_line\": 549,\n      \"git_blob\": \"55a8f2296013cbf31f8e110da4e024650b4d23d4\",\n      \"mode\": 420,\n      \"sha256\": \"f71cff8e7f770638df24c75f6e8f13e4a9a1268e9e866ec84e12092eeb76c04f\",\n      \"text\": \"static __always_inline\\nvoid bitmap_clear(unsigned long *map, unsigned int start, unsigned int nbits)\\n{\\n\\tif (__builtin_constant_p(nbits) && nbits == 1)\\n\\t\\t__clear_bit(start, map);\\n\\telse if (small_const_nbits(start + nbits))\\n\\t\\t*map &= ~GENMASK(start + nbits - 1, start);\\n\\telse if (__builtin_constant_p(start & BITMAP_MEM_MASK) &&\\n\\t\\t IS_ALIGNED(start, BITMAP_MEM_ALIGNMENT) &&\\n\\t\\t __builtin_constant_p(nbits & BITMAP_MEM_MASK) &&\\n\\t\\t IS_ALIGNED(nbits, BITMAP_MEM_ALIGNMENT))\\n\\t\\tmemset((char *)map + start / 8, 0, nbits / 8);\\n\\telse\\n\\t\\t__bitmap_clear(map, start, nbits);\\n}\\n\",\n      \"upstream_path\": \"include/linux/bitmap.h\"\n    },\n    {\n      \"bytes\": 80,\n      \"first_line\": 236,\n      \"git_blob\": \"429b43d17e02a860d8b1e82332b79d4314197a59\",\n      \"mode\": 420,\n      \"sha256\": \"70ebf760ac3162e08a07a29e1609a5e744ca34d9adcd4a1ab64522a096748f30\",\n      \"text\": \"#define BITMAP_FIRST_WORD_MASK(start) (~0UL << ((start) & (BITS_PER_LONG - 1)))\\n\",\n      \"upstream_path\": \"include/linux/bitmap.h\"\n    },\n    {\n      \"bytes\": 80,\n      \"first_line\": 237,\n      \"git_blob\": \"331c8bff7f150d0dec07fba7c76829e2357d4c57\",\n      \"mode\": 420,\n      \"sha256\": \"e626f2369078bbd2075c42414af7e3925e1be418ff4aff85263dbf9348af061b\",\n      \"text\": \"#define BITMAP_LAST_WORD_MASK(nbits) (~0UL >> (-(nbits) & (BITS_PER_LONG - 1)))\\n\",\n      \"upstream_path\": \"include/linux/bitmap.h\"\n    },\n    {\n      \"bytes\": 56,\n      \"first_line\": 8,\n      \"git_blob\": \"0b9832d15c4b5b20764225c63f0afa04a5ca6dd8\",\n      \"mode\": 420,\n      \"sha256\": \"b8afe7d5534ce692051961eb121a3a92e1c5255fa6ab2e3835ea313931c8edf5\",\n      \"text\": \"#define BIT_MASK(nr)\\t\\t(UL(1) << ((nr) % BITS_PER_LONG))\\n\",\n      \"upstream_path\": \"include/linux/bits.h\"\n    },\n    {\n      \"bytes\": 45,\n      \"first_line\": 9,\n      \"git_blob\": \"40669815c31413d8154f088384d654254fb35f9f\",\n      \"mode\": 420,\n      \"sha256\": \"916ffd37166f1aa07f462ce1a3ed8d7fb379cf194289223adc16ba783c9be3e8\",\n      \"text\": \"#define BIT_WORD(nr)\\t\\t((nr) / BITS_PER_LONG)\\n\",\n      \"upstream_path\": \"include/linux/bits.h\"\n    },\n    {\n      \"bytes\": 109,\n      \"first_line\": 44,\n      \"git_blob\": \"dfff1006c5ef8398a63eb43474c7dd742b6219ea\",\n      \"mode\": 420,\n      \"sha256\": \"7a46d7baeb5b5baa6d6f24dc3ef2785c4514a609e71a95e1884b3c5a002b23ed\",\n      \"text\": \"#define small_const_nbits(nbits) \\\\\\n\\t(__builtin_constant_p(nbits) && (nbits) <= BITS_PER_LONG && (nbits) > 0)\\n\",\n      \"upstream_path\": \"include/asm-generic/bitsperlong.h\"\n    },\n    {\n      \"bytes\": 209,\n      \"first_line\": 27,\n      \"git_blob\": \"d69ec96f92b74bbf687525abaeef884cadc13b30\",\n      \"mode\": 420,\n      \"sha256\": \"12049dc635c7eef357dd434ccd0d89a9ef1a191ecdeace398192de05b8d4bf06\",\n      \"text\": \"static __always_inline void\\ngeneric___set_bit(unsigned long nr, volatile unsigned long *addr)\\n{\\n\\tunsigned long mask = BIT_MASK(nr);\\n\\tunsigned long *p = ((unsigned long *)addr) + BIT_WORD(nr);\\n\\n\\t*p  |= mask;\\n}\\n\",\n      \"upstream_path\": \"include/asm-generic/bitops/generic-non-atomic.h\"\n    },\n    {\n      \"bytes\": 211,\n      \"first_line\": 36,\n      \"git_blob\": \"cf44b2d2acf72116b013d744d5db83d90c8a9585\",\n      \"mode\": 420,\n      \"sha256\": \"207a850f3790bf26778df7d1abab561e0b510d612cbba34c936c61f95165cfc8\",\n      \"text\": \"static __always_inline void\\ngeneric___clear_bit(unsigned long nr, volatile unsigned long *addr)\\n{\\n\\tunsigned long mask = BIT_MASK(nr);\\n\\tunsigned long *p = ((unsigned long *)addr) + BIT_WORD(nr);\\n\\n\\t*p &= ~mask;\\n}\\n\",\n      \"upstream_path\": \"include/asm-generic/bitops/generic-non-atomic.h\"\n    },\n    {\n      \"bytes\": 284,\n      \"first_line\": 46,\n      \"git_blob\": \"74409ed4f738ef917870d6b1fe51493f00e278b5\",\n      \"mode\": 420,\n      \"sha256\": \"6cbb90a6667f33f433daee9ffa753955940eb5df3d72dc04ec9c9ac8721c0f0f\",\n      \"text\": \"#define GENMASK_TYPE(t, h, l)\\t\\t\\t\\t\\t\\\\\\n\\t((t)(GENMASK_INPUT_CHECK(h, l) +\\t\\t\\t\\\\\\n\\t     (type_max(t) << (l) &\\t\\t\\t\\t\\\\\\n\\t      type_max(t) >> (BITS_PER_TYPE(t) - 1 - (h)))))\\n\\n#define GENMASK(h, l)\\t\\tGENMASK_TYPE(unsigned long, h, l)\\n#define GENMASK_ULL(h, l)\\tGENMASK_TYPE(unsigned long long, h, l)\\n\",\n      \"upstream_path\": \"include/linux/bits.h\"\n    },\n    {\n      \"bytes\": 295,\n      \"first_line\": 33,\n      \"git_blob\": \"0edb93c3403ecf3f7326c4a57c3f208d6e9357f3\",\n      \"mode\": 420,\n      \"sha256\": \"4207e70c8cf1bcd93264e6e42ea06430e504b57cc1792cdf87689c4c3dd5203c\",\n      \"text\": \"#define __type_half_max(type) ((type)1 << (8*sizeof(type) - 1 - is_signed_type(type)))\\n#define __type_max(T) ((T)((__type_half_max(T) - 1) + __type_half_max(T)))\\n#define type_max(t)\\t__type_max(typeof(t))\\n#define __type_min(T) ((T)((T)-type_max(T)-(T)1))\\n#define type_min(t)\\t__type_min(typeof(t))\",\n      \"upstream_path\": \"include/linux/overflow.h\"\n    }\n  ],\n  \"entry\": [\n    \"lib/bitmap.c:__bitmap_set\",\n    \"lib/bitmap.c:__bitmap_clear\",\n    \"include/linux/bitmap.h:bitmap_set\",\n    \"include/linux/bitmap.h:bitmap_clear\"\n  ],\n  \"files\": [\n    {\n      \"bytes\": 31839,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"7df1573a409c3c4959d119c337672965e27d5102\",\n      \"local_path\": \"tests/linux_reference/bitmap_range_locked/include/linux/bitmap.h\",\n      \"mode\": 420,\n      \"repository\": \"gregkh/linux\",\n      \"sha256\": \"394f0003abc46eae306b4eaacf1467aaa5afed74618b2585945a5848f822d38f\",\n      \"upstream_path\": \"include/linux/bitmap.h\"\n    },\n    {\n      \"bytes\": 2901,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"b7509f15718e620d5508040e84c456c9ce96618f\",\n      \"local_path\": \"tests/linux_reference/bitmap_range_locked/include/linux/bits.h\",\n      \"mode\": 420,\n      \"repository\": \"gregkh/linux\",\n      \"sha256\": \"6a9733a90bf9287535cbe4b5da6362d7107c1fc505bf2b24186ac3c7f514a77c\",\n      \"upstream_path\": \"include/linux/bits.h\"\n    },\n    {\n      \"bytes\": 10494,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"657eab2725ceff50516fd807458620c5ea5a1b86\",\n      \"local_path\": \"tests/linux_reference/bitmap_range_locked/include/linux/bitops.h\",\n      \"mode\": 420,\n      \"repository\": \"gregkh/linux\",\n      \"sha256\": \"fdee528a2e2a17a568d305dd40cfa6f1bea510e155a0ed32df53bfda47a45209\",\n      \"upstream_path\": \"include/linux/bitops.h\"\n    },\n    {\n      \"bytes\": 11342,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"c2ce213f2b9bf66960fe9ad9884b312875389db2\",\n      \"local_path\": \"tests/linux_reference/bitmap_range_locked/arch/x86/include/asm/bitops.h\",\n      \"mode\": 420,\n      \"repository\": \"gregkh/linux\",\n      \"sha256\": \"90f9020b5b66d4d042cee0ed601133d77b27878fb2c839e8fe79fc36e58d7008\",\n      \"upstream_path\": \"arch/x86/include/asm/bitops.h\"\n    },\n    {\n      \"bytes\": 321,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"5d72c84588388793d0d54a21b8252c48af3347d6\",\n      \"local_path\": \"tests/linux_reference/bitmap_range_locked/arch/x86/include/uapi/asm/bitsperlong.h\",\n      \"mode\": 420,\n      \"repository\": \"gregkh/linux\",\n      \"sha256\": \"8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43\",\n      \"upstream_path\": \"arch/x86/include/uapi/asm/bitsperlong.h\"\n    },\n    {\n      \"bytes\": 1466,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0\",\n      \"local_path\": \"tests/linux_reference/bitmap_range_locked/include/asm-generic/bitsperlong.h\",\n      \"mode\": 420,\n      \"repository\": \"gregkh/linux\",\n      \"sha256\": \"58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b\",\n      \"upstream_path\": \"include/asm-generic/bitsperlong.h\"\n    },\n    {\n      \"bytes\": 1107,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"fadb3f857f2855db40dca88333d977e6a51b4c11\",\n      \"local_path\": \"tests/linux_reference/bitmap_range_locked/include/uapi/asm-generic/bitsperlong.h\",\n      \"mode\": 420,\n      \"repository\": \"gregkh/linux\",\n      \"sha256\": \"fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6\",\n      \"upstream_path\": \"include/uapi/asm-generic/bitsperlong.h\"\n    },\n    {\n      \"bytes\": 863,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"a248545f1e18ca3919a3971fa2df23ec09194807\",\n      \"local_path\": \"tests/linux_reference/bitmap_range_locked/include/asm-generic/int-ll64.h\",\n      \"mode\": 420,\n      \"repository\": \"gregkh/linux\",\n      \"sha256\": \"6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a\",\n      \"upstream_path\": \"include/asm-generic/int-ll64.h\"\n    },\n    {\n      \"bytes\": 879,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"1ed06964257c384b9a8cb0df90a650d043f8f232\",\n      \"local_path\": \"tests/linux_reference/bitmap_range_locked/include/uapi/asm-generic/int-ll64.h\",\n      \"mode\": 420,\n      \"repository\": \"gregkh/linux\",\n      \"sha256\": \"faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc\",\n      \"upstream_path\": \"include/uapi/asm-generic/int-ll64.h\"\n    },\n    {\n      \"bytes\": 248,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"7ad4dd01b8bf06ea32de159e04ab96bf2396dec0\",\n      \"local_path\": \"tests/linux_reference/bitmap_range_locked/include/uapi/asm-generic/types.h\",\n      \"mode\": 420,\n      \"repository\": \"gregkh/linux\",\n      \"sha256\": \"e768a8355242ccf2c18e629ff7cebd9cbeda19e7f6823e16f163efa02ce29d35\",\n      \"upstream_path\": \"include/uapi/asm-generic/types.h\"\n    },\n    {\n      \"bytes\": 7039,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"53e0adca4b9fb516e5b7bbcaadeced855fa567b2\",\n      \"local_path\": \"tests/linux_reference/bitmap_range_locked/include/linux/types.h\",\n      \"mode\": 420,\n      \"repository\": \"gregkh/linux\",\n      \"sha256\": \"d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6\",\n      \"upstream_path\": \"include/linux/types.h\"\n    },\n    {\n      \"bytes\": 2035,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"48b933938877d95d6c2a412ed2d7b2e62ace2797\",\n      \"local_path\": \"tests/linux_reference/bitmap_range_locked/include/uapi/linux/types.h\",\n      \"mode\": 420,\n      \"repository\": \"gregkh/linux\",\n      \"sha256\": \"f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd\",\n      \"upstream_path\": \"include/uapi/linux/types.h\"\n    },\n    {\n      \"bytes\": 1481,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"8b0c754bab02562b28ac7e7a539c7652764cdbb7\",\n      \"local_path\": \"tests/linux_reference/bitmap_range_locked/include/linux/errno.h\",\n      \"mode\": 420,\n      \"repository\": \"gregkh/linux\",\n      \"sha256\": \"e49469284a3014e6cbca27f852a75e4e540818d38b33edff7eb2c4fe8dd268c6\",\n      \"upstream_path\": \"include/linux/errno.h\"\n    },\n    {\n      \"bytes\": 23,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"70f2bd34e3354bc551ae6d0481f752c642ad6a40\",\n      \"local_path\": \"tests/linux_reference/bitmap_range_locked/include/uapi/linux/errno.h\",\n      \"mode\": 420,\n      \"repository\": \"gregkh/linux\",\n      \"sha256\": \"a47fb2f49bce0546a1e88805cec954338abb1b2ac87de042166e8e3a74b23261\",\n      \"upstream_path\": \"include/uapi/linux/errno.h\"\n    },\n    {\n      \"bytes\": 1612,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"9653140bff92dd2ee5a261a66dfe6c5687c3e956\",\n      \"local_path\": \"tests/linux_reference/bitmap_range_locked/include/uapi/asm-generic/errno-base.h\",\n      \"mode\": 420,\n      \"repository\": \"gregkh/linux\",\n      \"sha256\": \"2c148e92b8318deeb767fabd60822113e575ee664ff09a1873aed8f7a495793c\",\n      \"upstream_path\": \"include/uapi/asm-generic/errno-base.h\"\n    },\n    {\n      \"bytes\": 5826,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"bd78e69e0a43f190dffb9870e9cc68d5391f2b8d\",\n      \"local_path\": \"tests/linux_reference/bitmap_range_locked/include/uapi/asm-generic/errno.h\",\n      \"mode\": 420,\n      \"repository\": \"gregkh/linux\",\n      \"sha256\": \"66a5ad60566fdd62e41701bcfc42bfeca5e5696ad1d47d78981575e0c51622be\",\n      \"upstream_path\": \"include/uapi/asm-generic/errno.h\"\n    },\n    {\n      \"bytes\": 20051,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"a8cb6319b4fb7cffea42067464e4de817f8c3761\",\n      \"local_path\": \"tests/linux_reference/bitmap_range_locked/include/linux/overflow.h\",\n      \"mode\": 420,\n      \"repository\": \"gregkh/linux\",\n      \"sha256\": \"2fe83917dd2718dec8a52c5eb0bb20b4e4bf6e2b2588c9e1a4d36c8a7d97dd3d\",\n      \"upstream_path\": \"include/linux/overflow.h\"\n    },\n    {\n      \"bytes\": 209,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"388b212088ea6a38383918d9d46b82321b11c3d3\",\n      \"local_path\": \"tests/linux_reference/bitmap_range_locked/include/vdso/bits.h\",\n      \"mode\": 420,\n      \"repository\": \"gregkh/linux\",\n      \"sha256\": \"ef5190bae70874421bd1cd564885f483787203cb65485af5104d57991238538b\",\n      \"upstream_path\": \"include/vdso/bits.h\"\n    },\n    {\n      \"bytes\": 459,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"a04afef9efca42f062e142fcb33f5d267512b1e5\",\n      \"local_path\": \"tests/linux_reference/bitmap_range_locked/include/uapi/linux/bits.h\",\n      \"mode\": 420,\n      \"repository\": \"gregkh/linux\",\n      \"sha256\": \"384a342b436c974782d101b5ba6e43d35c23d93de0f6530b22b513d46ff094e8\",\n      \"upstream_path\": \"include/uapi/linux/bits.h\"\n    },\n    {\n      \"bytes\": 27989,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"ed685127a1073b175f8a15352b59749b790dd8d4\",\n      \"local_path\": \"tests/linux_reference/bitmap_range_locked/lib/bitmap.c\",\n      \"mode\": 420,\n      \"repository\": \"gregkh/linux\",\n      \"sha256\": \"6d4ec405b29e5392f5bbbc5d2314f2dd4e9a68c7aede1d0cbd6e1ed60882fa56\",\n      \"upstream_path\": \"lib/bitmap.c\"\n    },\n    {\n      \"bytes\": 701,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"71f8d54a5195e919bb51e3311df3150b087fbacd\",\n      \"local_path\": \"tests/linux_reference/bitmap_range_locked/include/asm-generic/bitops/non-atomic.h\",\n      \"mode\": 420,\n      \"repository\": \"gregkh/linux\",\n      \"sha256\": \"63fe3d20abd80251f1377a20dd4d6701ea57895070bf3e4d34101db28faec20c\",\n      \"upstream_path\": \"include/asm-generic/bitops/non-atomic.h\"\n    },\n    {\n      \"bytes\": 5310,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"564a8c675d85898a601e889ab471880ef70c8068\",\n      \"local_path\": \"tests/linux_reference/bitmap_range_locked/include/asm-generic/bitops/generic-non-atomic.h\",\n      \"mode\": 420,\n      \"repository\": \"gregkh/linux\",\n      \"sha256\": \"2a8c37f42a26734a4313527789c6ad5b0e3437558820456b3e64c08f497b5e80\",\n      \"upstream_path\": \"include/asm-generic/bitops/generic-non-atomic.h\"\n    },\n    {\n      \"bytes\": 588,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"0ddc78dfc358bece4d4f6a40036e0e11e73684b5\",\n      \"local_path\": \"tests/linux_reference/bitmap_range_locked/include/asm-generic/bitops/non-instrumented-non-atomic.h\",\n      \"mode\": 420,\n      \"repository\": \"gregkh/linux\",\n      \"sha256\": \"67efd9982f1951fd1f7b7edbc96f3078e9298b135317df27a7ba64fbc3ef06d0\",\n      \"upstream_path\": \"include/asm-generic/bitops/non-instrumented-non-atomic.h\"\n    },\n    {\n      \"bytes\": 4863,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"2b238b161a6206e6702a34523ee4043d7dd65d96\",\n      \"local_path\": \"tests/linux_reference/bitmap_range_locked/include/asm-generic/bitops/instrumented-non-atomic.h\",\n      \"mode\": 420,\n      \"repository\": \"gregkh/linux\",\n      \"sha256\": \"d11acfb0ed2115e39ec54a926e9b7766f4bddfd0679d06eccce47260cc0a0547\",\n      \"upstream_path\": \"include/asm-generic/bitops/instrumented-non-atomic.h\"\n    },\n    {\n      \"bytes\": 100,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"81b8aae5a8559c9fabf0665c48d8e8659db4f239\",\n      \"local_path\": \"tests/linux_reference/bitmap_range_locked/include/linux/const.h\",\n      \"mode\": 420,\n      \"repository\": \"gregkh/linux\",\n      \"sha256\": \"17aaf8663019f1988881952a031fa12aefa9127af9ea1d546202af632b2f0adf\",\n      \"upstream_path\": \"include/linux/const.h\"\n    },\n    {\n      \"bytes\": 2185,\n      \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n      \"git_blob\": \"565f309b9df8b158b8c5f91ccec25b55e957480d\",\n      \"local_path\": \"tests/linux_reference/bitmap_range_locked/include/uapi/linux/const.h\",\n      \"mode\": 420,\n      \"repository\": \"gregkh/linux\",\n      \"sha256\": \"806c87c44e0a1a267b996c669ef36faeec94fee46bc4513f0d332d2169718855\",\n      \"upstream_path\": \"include/uapi/linux/const.h\"\n    }\n  ],\n  \"linux\": {\n    \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n    \"repository\": \"gregkh/linux\"\n  },\n  \"no_C_compilation\": true,\n  \"numeric_contract\": {\n    \"end\": \"mathematical start+count computed in u64 before bounds check; no modulo32 endpoint admission\",\n    \"internal_len_admitted\": \"0 through 32768, so positive internal int arithmetic is defined\",\n    \"raw_start_and_count\": \"exact u64 carriers; low32 in both profiles\",\n    \"unsigned_int_bits\": 32,\n    \"unsigned_long_profiles\": [\n      32,\n      64\n    ]\n  },\n  \"repository\": \"gregkh/linux\",\n  \"schema\": \"heptakernel.linux-bitmap-range-v1-source-lock.v1\",\n  \"scope\": \"Complete selected source files and defining regions for non-atomic bitmap range mutation. This is not a complete C compilation dependency closure.\"\n}\n"
ABI_BYTES = "{\n  \"admission_order\": [\n    \"Require bitmap length <=4096 before reading or writing any bitmap byte.\",\n    \"Normalize both raw start and raw count to unsigned int low32 in both word-width profiles.\",\n    \"If normalized count is zero, return success without any bitmap load or store; do not require a representable nonempty interval.\",\n    \"Compute the mathematical normalized start+count in u64 and require it <=32768; do not admit a wrapped u32 endpoint.\",\n    \"Require ceil(end/W)*(W/8) <= captured byte length before any load/store.\",\n    \"Handle a single partial byte or the two endpoint bytes with masks; directly write the complete middle bytes as 0x00 or 0xff, preserving every other bit and the complete outer allocation.\"\n  ],\n  \"default_runtime_integrated\": false,\n  \"exact_refusal_cost\": {\n    \"capture\": \"6 instructions, 2 blocks, zero loads/stores\",\n    \"complete_word_extent\": \"25 instructions, 5 blocks, zero loads/stores\",\n    \"wide_endpoint\": \"16 instructions, 4 blocks, zero loads/stores\"\n  },\n  \"exact_success_cost\": {\n    \"N\": \"ceil(end/8)-floor(start/8), from 1 through 4096\",\n    \"empty\": \"12 instructions, 3 blocks, zero loads/stores\",\n    \"max_blocks\": 4102,\n    \"max_clear_instructions\": 20530,\n    \"max_set_instructions\": 20528,\n    \"multiple_byte_clear\": \"50 + 5*N instructions, N + 6 blocks, 2 endpoint loads and N stores\",\n    \"multiple_byte_set\": \"48 + 5*N instructions, N + 6 blocks, 2 endpoint loads and N stores\",\n    \"single_byte_clear\": \"49 instructions, 7 blocks, 1 load and 1 store\",\n    \"single_byte_set\": \"48 instructions, 7 blocks, 1 load and 1 store\"\n  },\n  \"expected_metadata_bytes\": 1312,\n  \"export_count\": 4,\n  \"exports\": [\n    {\n      \"clear\": false,\n      \"effect_mask\": 14,\n      \"effects\": [\n        \"read\",\n        \"write\",\n        \"trap\"\n      ],\n      \"metadata_contract\": 1,\n      \"name\": \"native_linux_bitmap_set32_v1\",\n      \"normalization\": \"raw start and count modulo 2^32 in both word-width profiles\",\n      \"parameter_codes\": [\n        7,\n        1,\n        1\n      ],\n      \"parameters\": [\n        \"bitmap:mutbuf\",\n        \"raw_start:u64\",\n        \"raw_count:u64\"\n      ],\n      \"result\": \"u64\",\n      \"result_code\": 1,\n      \"scalar_register_words\": 4,\n      \"unsigned_int_bits\": 32,\n      \"unsigned_long_bits\": 32\n    },\n    {\n      \"clear\": true,\n      \"effect_mask\": 14,\n      \"effects\": [\n        \"read\",\n        \"write\",\n        \"trap\"\n      ],\n      \"metadata_contract\": 1,\n      \"name\": \"native_linux_bitmap_clear32_v1\",\n      \"normalization\": \"raw start and count modulo 2^32 in both word-width profiles\",\n      \"parameter_codes\": [\n        7,\n        1,\n        1\n      ],\n      \"parameters\": [\n        \"bitmap:mutbuf\",\n        \"raw_start:u64\",\n        \"raw_count:u64\"\n      ],\n      \"result\": \"u64\",\n      \"result_code\": 1,\n      \"scalar_register_words\": 4,\n      \"unsigned_int_bits\": 32,\n      \"unsigned_long_bits\": 32\n    },\n    {\n      \"clear\": false,\n      \"effect_mask\": 14,\n      \"effects\": [\n        \"read\",\n        \"write\",\n        \"trap\"\n      ],\n      \"metadata_contract\": 1,\n      \"name\": \"native_linux_bitmap_set64_v1\",\n      \"normalization\": \"raw start and count modulo 2^32 in both word-width profiles\",\n      \"parameter_codes\": [\n        7,\n        1,\n        1\n      ],\n      \"parameters\": [\n        \"bitmap:mutbuf\",\n        \"raw_start:u64\",\n        \"raw_count:u64\"\n      ],\n      \"result\": \"u64\",\n      \"result_code\": 1,\n      \"scalar_register_words\": 4,\n      \"unsigned_int_bits\": 32,\n      \"unsigned_long_bits\": 64\n    },\n    {\n      \"clear\": true,\n      \"effect_mask\": 14,\n      \"effects\": [\n        \"read\",\n        \"write\",\n        \"trap\"\n      ],\n      \"metadata_contract\": 1,\n      \"name\": \"native_linux_bitmap_clear64_v1\",\n      \"normalization\": \"raw start and count modulo 2^32 in both word-width profiles\",\n      \"parameter_codes\": [\n        7,\n        1,\n        1\n      ],\n      \"parameters\": [\n        \"bitmap:mutbuf\",\n        \"raw_start:u64\",\n        \"raw_count:u64\"\n      ],\n      \"result\": \"u64\",\n      \"result_code\": 1,\n      \"scalar_register_words\": 4,\n      \"unsigned_int_bits\": 32,\n      \"unsigned_long_bits\": 64\n    }\n  ],\n  \"failure_contract\": \"Every explicit HIA invalid-input return occurs before the first bitmap load or store. No hardware-fault, cancellation, concurrent-writer or hardware-atomicity guarantee is claimed.\",\n  \"failure_preserves_entire_output_root\": true,\n  \"full_linux_acceptance\": \"HOLD\",\n  \"import_count\": 0,\n  \"imports\": [],\n  \"input_domain\": \"One stable resident mutable bitmap view of at most 4096 bytes, and two exact raw u64 carriers. Zero low32 count succeeds without access only after the capture-size guard. Nonzero count requires a mathematical low32 start+count <=32768 and every intersected unsigned-long word fully captured.\",\n  \"input_is_readonly\": false,\n  \"linux_reference\": {\n    \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n    \"lock\": \"compatibility/native-linux-bitmap-range-v1-linux-source-lock.json\"\n  },\n  \"linux_source_lock\": \"compatibility/native-linux-bitmap-range-v1-linux-source-lock.json\",\n  \"metadata_contract\": 1,\n  \"output\": {\n    \"argument_index\": 0,\n    \"bit_numbering\": \"little-endian bytes, least-significant bit first\",\n    \"bytes\": \"supplied bitmap view length\",\n    \"dynamic_bytes\": true,\n    \"failure_errno\": {\n      \"invalid\": -22\n    },\n    \"failure_return_u64\": {\n      \"invalid\": \"18446744073709551594\"\n    },\n    \"in_place\": true,\n    \"outside_interval\": \"Every bit outside [normalized_start,normalized_start+normalized_count) remains unchanged.\",\n    \"success_status\": 0\n  },\n  \"preconditions\": [\n    \"The mutable view is resident, stable and exclusively borrowed for the complete synchronous call.\",\n    \"No other live argument or concurrent actor aliases or modifies this mutable root.\",\n    \"The view admission boundary does not model invalid C pointers, page faults, sanitizer instrumentation, live kernel memory, locking or allocation.\"\n  ],\n  \"profile\": \"hepta.hia.program.disjoint.v1\",\n  \"qualification\": {\n    \"new_guest_boots\": 0,\n    \"new_hia_compilations\": 0,\n    \"new_library_loads\": 0,\n    \"new_native_calls\": 0,\n    \"stage\": \"unexecuted_source_candidate\"\n  },\n  \"schema\": \"heptakernel.native-linux-bitmap-range-v1-abi.v1\",\n  \"source\": \"src/linux_bitmap_range_v1.hepta\",\n  \"source_counts\": {\n    \"blocks\": 44,\n    \"functions\": 4,\n    \"instructions\": 298\n  },\n  \"source_identity\": {\n    \"bytes\": 21511,\n    \"git_blob\": \"3c76a9bda4998c1ddb87e4e29ea6b7d9ba3c4d3e\",\n    \"sha256\": \"2b9f66bffeafce0e8feaea279add464e659a7a0c243720ebcafb2c88baac17f9\"\n  },\n  \"source_interpreter_bounds\": {\n    \"active_frames\": 1,\n    \"block_fuel\": 8192,\n    \"blocks_per_function\": 32,\n    \"instruction_fuel\": 65536,\n    \"instructions_per_block\": 16,\n    \"max_source_bytes\": 65536,\n    \"max_source_lines\": 1024\n  },\n  \"support_notes\": [\n    \"32/64 selects the Linux unsigned-long storage contract; the future machine ABI remains ELF64 x86-64, not a claim of a separate 32-bit host ABI.\",\n    \"The public Linux functions return void; success 0 and encoded EINVAL belong to this explicit bounded wrapper.\",\n    \"The HIA byte schedule is semantically equivalent on admitted ranges, not an instruction-for-instruction reproduction of Linux's word accesses or compiler constant specializations.\",\n    \"This leaf supports future bitmap allocation and scheduler-mask work; those subsystems and their synchronization remain separate work.\"\n  ]\n}\n"

PUBLIC_SOURCE = "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(native_linux_bitmap_set32_v1,native_linux_bitmap_clear32_v1,native_linux_bitmap_set64_v1,native_linux_bitmap_clear64_v1)\nfn native_linux_bitmap_set32_v1(bitmap:mutbuf,raw_start:u64,raw_count:u64) -> (u64) effects(read,write,trap) entry(start)\nblock start(bitmap:mutbuf,raw_start:u64,raw_count:u64)\n  capture_size:usize = buffer.len(bitmap)\n  capture_limit:usize = const() {\"value\":4096}\n  bounded_capture:bool = compare.le(capture_size,capture_limit)\n  branch bounded_capture normalize(bitmap,raw_start,raw_count,capture_size) invalid()\nblock normalize(normal_map:mutbuf,normal_raw_start:u64,normal_raw_count:u64,normal_capacity:usize)\n  unsigned_int_mask:u64 = const() {\"value\":4294967295}\n  normalized_start:u64 = bit.and(normal_raw_start,unsigned_int_mask)\n  normalized_count:u64 = bit.and(normal_raw_count,unsigned_int_mask)\n  empty_count:u64 = const() {\"value\":0}\n  is_empty:bool = compare.eq(normalized_count,empty_count)\n  branch is_empty success() check_end(normal_map,normalized_start,normalized_count,normal_capacity)\nblock check_end(range_map:mutbuf,range_start:u64,range_count:u64,range_capacity:usize)\n  range_end:u64 = int.add.wrap(range_start,range_count)\n  range_limit:u64 = const() {\"value\":32768}\n  bounded_end:bool = compare.le(range_end,range_limit)\n  branch bounded_end extent(range_map,range_start,range_end,range_capacity) invalid()\nblock extent(extent_map:mutbuf,extent_start:u64,extent_end:u64,extent_capacity:usize)\n  word_padding:u64 = const() {\"value\":31}\n  padded_end:u64 = int.add.wrap(extent_end,word_padding)\n  word_shift:u64 = const() {\"value\":5}\n  word_count:u64 = int.shr.checked(padded_end,word_shift)\n  word_bytes:u64 = const() {\"value\":4}\n  required_bytes:u64 = int.mul.wrap(word_count,word_bytes)\n  available_bytes:u64 = int.cast(extent_capacity) {\"mode\":\"wrap\"}\n  complete_extent:bool = compare.le(required_bytes,available_bytes)\n  branch complete_extent masks(extent_map,extent_start,extent_end) invalid()\nblock masks(mask_map:mutbuf,mask_start:u64,mask_end:u64)\n  end_decrement:u64 = const() {\"value\":1}\n  last_bit:u64 = int.sub.wrap(mask_end,end_decrement)\n  byte_shift:u64 = const() {\"value\":3}\n  bit_index_mask:u64 = const() {\"value\":7}\n  full_byte_mask:u64 = const() {\"value\":255}\n  first_byte:u64 = int.shr.checked(mask_start,byte_shift)\n  last_byte:u64 = int.shr.checked(last_bit,byte_shift)\n  first_bit_index:u64 = bit.and(mask_start,bit_index_mask)\n  last_bit_index:u64 = bit.and(last_bit,bit_index_mask)\n  shifted_first_mask:u64 = int.shl.checked(full_byte_mask,first_bit_index)\n  first_byte_mask:u64 = bit.and(shifted_first_mask,full_byte_mask)\n  trailing_shift:u64 = int.sub.wrap(bit_index_mask,last_bit_index)\n  last_byte_mask:u64 = int.shr.checked(full_byte_mask,trailing_shift)\n  one_byte_only:bool = compare.eq(first_byte,last_byte)\n  branch one_byte_only single_write(mask_map,first_byte,first_byte_mask,last_byte_mask) head_write(mask_map,first_byte,last_byte,first_byte_mask,last_byte_mask)\nblock single_write(single_map:mutbuf,single_index:u64,single_front:u64,single_back:u64)\n  single_mask:u64 = bit.and(single_front,single_back)\n  single_offset:usize = int.cast(single_index) {\"mode\":\"wrap\"}\n  single_old_byte:u8 = buffer.load(single_map,single_offset)\n  single_old_word:u64 = int.cast(single_old_byte) {\"mode\":\"wrap\"}\n  single_changed:u64 = bit.or(single_old_word,single_mask)\n  single_new_byte:u8 = int.cast(single_changed) {\"mode\":\"wrap\"}\n  _ = buffer.store(single_map,single_offset,single_new_byte)\n  jump success()\nblock head_write(head_map:mutbuf,head_index:u64,head_last:u64,head_front_mask:u64,head_tail_mask:u64)\n  head_offset:usize = int.cast(head_index) {\"mode\":\"wrap\"}\n  head_old_byte:u8 = buffer.load(head_map,head_offset)\n  head_old_word:u64 = int.cast(head_old_byte) {\"mode\":\"wrap\"}\n  head_changed:u64 = bit.or(head_old_word,head_front_mask)\n  head_new_byte:u8 = int.cast(head_changed) {\"mode\":\"wrap\"}\n  _ = buffer.store(head_map,head_offset,head_new_byte)\n  head_one:u64 = const() {\"value\":1}\n  head_next:u64 = int.add.wrap(head_index,head_one)\n  head_fill:u8 = const() {\"value\":255}\n  middle_exists:bool = compare.lt(head_next,head_last)\n  branch middle_exists middle_write(head_map,head_next,head_last,head_tail_mask,head_fill,head_one) tail_write(head_map,head_last,head_tail_mask)\nblock middle_write(middle_map:mutbuf,middle_index:u64,middle_last:u64,middle_tail_mask:u64,middle_fill:u8,middle_one:u64)\n  middle_offset:usize = int.cast(middle_index) {\"mode\":\"wrap\"}\n  _ = buffer.store(middle_map,middle_offset,middle_fill)\n  middle_next:u64 = int.add.wrap(middle_index,middle_one)\n  middle_more:bool = compare.lt(middle_next,middle_last)\n  branch middle_more middle_write(middle_map,middle_next,middle_last,middle_tail_mask,middle_fill,middle_one) tail_write(middle_map,middle_last,middle_tail_mask)\nblock tail_write(tail_map:mutbuf,tail_index:u64,tail_mask:u64)\n  tail_offset:usize = int.cast(tail_index) {\"mode\":\"wrap\"}\n  tail_old_byte:u8 = buffer.load(tail_map,tail_offset)\n  tail_old_word:u64 = int.cast(tail_old_byte) {\"mode\":\"wrap\"}\n  tail_changed:u64 = bit.or(tail_old_word,tail_mask)\n  tail_new_byte:u8 = int.cast(tail_changed) {\"mode\":\"wrap\"}\n  _ = buffer.store(tail_map,tail_offset,tail_new_byte)\n  jump success()\nblock success()\n  success_code:u64 = const() {\"value\":0}\n  ret(success_code)\nblock invalid()\n  invalid_code:u64 = const() {\"value\":18446744073709551594}\n  ret(invalid_code)\nend\nfn native_linux_bitmap_clear32_v1(bitmap:mutbuf,raw_start:u64,raw_count:u64) -> (u64) effects(read,write,trap) entry(start)\nblock start(bitmap:mutbuf,raw_start:u64,raw_count:u64)\n  capture_size:usize = buffer.len(bitmap)\n  capture_limit:usize = const() {\"value\":4096}\n  bounded_capture:bool = compare.le(capture_size,capture_limit)\n  branch bounded_capture normalize(bitmap,raw_start,raw_count,capture_size) invalid()\nblock normalize(normal_map:mutbuf,normal_raw_start:u64,normal_raw_count:u64,normal_capacity:usize)\n  unsigned_int_mask:u64 = const() {\"value\":4294967295}\n  normalized_start:u64 = bit.and(normal_raw_start,unsigned_int_mask)\n  normalized_count:u64 = bit.and(normal_raw_count,unsigned_int_mask)\n  empty_count:u64 = const() {\"value\":0}\n  is_empty:bool = compare.eq(normalized_count,empty_count)\n  branch is_empty success() check_end(normal_map,normalized_start,normalized_count,normal_capacity)\nblock check_end(range_map:mutbuf,range_start:u64,range_count:u64,range_capacity:usize)\n  range_end:u64 = int.add.wrap(range_start,range_count)\n  range_limit:u64 = const() {\"value\":32768}\n  bounded_end:bool = compare.le(range_end,range_limit)\n  branch bounded_end extent(range_map,range_start,range_end,range_capacity) invalid()\nblock extent(extent_map:mutbuf,extent_start:u64,extent_end:u64,extent_capacity:usize)\n  word_padding:u64 = const() {\"value\":31}\n  padded_end:u64 = int.add.wrap(extent_end,word_padding)\n  word_shift:u64 = const() {\"value\":5}\n  word_count:u64 = int.shr.checked(padded_end,word_shift)\n  word_bytes:u64 = const() {\"value\":4}\n  required_bytes:u64 = int.mul.wrap(word_count,word_bytes)\n  available_bytes:u64 = int.cast(extent_capacity) {\"mode\":\"wrap\"}\n  complete_extent:bool = compare.le(required_bytes,available_bytes)\n  branch complete_extent masks(extent_map,extent_start,extent_end) invalid()\nblock masks(mask_map:mutbuf,mask_start:u64,mask_end:u64)\n  end_decrement:u64 = const() {\"value\":1}\n  last_bit:u64 = int.sub.wrap(mask_end,end_decrement)\n  byte_shift:u64 = const() {\"value\":3}\n  bit_index_mask:u64 = const() {\"value\":7}\n  full_byte_mask:u64 = const() {\"value\":255}\n  first_byte:u64 = int.shr.checked(mask_start,byte_shift)\n  last_byte:u64 = int.shr.checked(last_bit,byte_shift)\n  first_bit_index:u64 = bit.and(mask_start,bit_index_mask)\n  last_bit_index:u64 = bit.and(last_bit,bit_index_mask)\n  shifted_first_mask:u64 = int.shl.checked(full_byte_mask,first_bit_index)\n  first_byte_mask:u64 = bit.and(shifted_first_mask,full_byte_mask)\n  trailing_shift:u64 = int.sub.wrap(bit_index_mask,last_bit_index)\n  last_byte_mask:u64 = int.shr.checked(full_byte_mask,trailing_shift)\n  one_byte_only:bool = compare.eq(first_byte,last_byte)\n  branch one_byte_only single_write(mask_map,first_byte,first_byte_mask,last_byte_mask) head_write(mask_map,first_byte,last_byte,first_byte_mask,last_byte_mask)\nblock single_write(single_map:mutbuf,single_index:u64,single_front:u64,single_back:u64)\n  single_mask:u64 = bit.and(single_front,single_back)\n  single_offset:usize = int.cast(single_index) {\"mode\":\"wrap\"}\n  single_old_byte:u8 = buffer.load(single_map,single_offset)\n  single_old_word:u64 = int.cast(single_old_byte) {\"mode\":\"wrap\"}\n  single_inverse:u64 = bit.not(single_mask)\n  single_changed:u64 = bit.and(single_old_word,single_inverse)\n  single_new_byte:u8 = int.cast(single_changed) {\"mode\":\"wrap\"}\n  _ = buffer.store(single_map,single_offset,single_new_byte)\n  jump success()\nblock head_write(head_map:mutbuf,head_index:u64,head_last:u64,head_front_mask:u64,head_tail_mask:u64)\n  head_offset:usize = int.cast(head_index) {\"mode\":\"wrap\"}\n  head_old_byte:u8 = buffer.load(head_map,head_offset)\n  head_old_word:u64 = int.cast(head_old_byte) {\"mode\":\"wrap\"}\n  head_inverse:u64 = bit.not(head_front_mask)\n  head_changed:u64 = bit.and(head_old_word,head_inverse)\n  head_new_byte:u8 = int.cast(head_changed) {\"mode\":\"wrap\"}\n  _ = buffer.store(head_map,head_offset,head_new_byte)\n  head_one:u64 = const() {\"value\":1}\n  head_next:u64 = int.add.wrap(head_index,head_one)\n  head_fill:u8 = const() {\"value\":0}\n  middle_exists:bool = compare.lt(head_next,head_last)\n  branch middle_exists middle_write(head_map,head_next,head_last,head_tail_mask,head_fill,head_one) tail_write(head_map,head_last,head_tail_mask)\nblock middle_write(middle_map:mutbuf,middle_index:u64,middle_last:u64,middle_tail_mask:u64,middle_fill:u8,middle_one:u64)\n  middle_offset:usize = int.cast(middle_index) {\"mode\":\"wrap\"}\n  _ = buffer.store(middle_map,middle_offset,middle_fill)\n  middle_next:u64 = int.add.wrap(middle_index,middle_one)\n  middle_more:bool = compare.lt(middle_next,middle_last)\n  branch middle_more middle_write(middle_map,middle_next,middle_last,middle_tail_mask,middle_fill,middle_one) tail_write(middle_map,middle_last,middle_tail_mask)\nblock tail_write(tail_map:mutbuf,tail_index:u64,tail_mask:u64)\n  tail_offset:usize = int.cast(tail_index) {\"mode\":\"wrap\"}\n  tail_old_byte:u8 = buffer.load(tail_map,tail_offset)\n  tail_old_word:u64 = int.cast(tail_old_byte) {\"mode\":\"wrap\"}\n  tail_inverse:u64 = bit.not(tail_mask)\n  tail_changed:u64 = bit.and(tail_old_word,tail_inverse)\n  tail_new_byte:u8 = int.cast(tail_changed) {\"mode\":\"wrap\"}\n  _ = buffer.store(tail_map,tail_offset,tail_new_byte)\n  jump success()\nblock success()\n  success_code:u64 = const() {\"value\":0}\n  ret(success_code)\nblock invalid()\n  invalid_code:u64 = const() {\"value\":18446744073709551594}\n  ret(invalid_code)\nend\nfn native_linux_bitmap_set64_v1(bitmap:mutbuf,raw_start:u64,raw_count:u64) -> (u64) effects(read,write,trap) entry(start)\nblock start(bitmap:mutbuf,raw_start:u64,raw_count:u64)\n  capture_size:usize = buffer.len(bitmap)\n  capture_limit:usize = const() {\"value\":4096}\n  bounded_capture:bool = compare.le(capture_size,capture_limit)\n  branch bounded_capture normalize(bitmap,raw_start,raw_count,capture_size) invalid()\nblock normalize(normal_map:mutbuf,normal_raw_start:u64,normal_raw_count:u64,normal_capacity:usize)\n  unsigned_int_mask:u64 = const() {\"value\":4294967295}\n  normalized_start:u64 = bit.and(normal_raw_start,unsigned_int_mask)\n  normalized_count:u64 = bit.and(normal_raw_count,unsigned_int_mask)\n  empty_count:u64 = const() {\"value\":0}\n  is_empty:bool = compare.eq(normalized_count,empty_count)\n  branch is_empty success() check_end(normal_map,normalized_start,normalized_count,normal_capacity)\nblock check_end(range_map:mutbuf,range_start:u64,range_count:u64,range_capacity:usize)\n  range_end:u64 = int.add.wrap(range_start,range_count)\n  range_limit:u64 = const() {\"value\":32768}\n  bounded_end:bool = compare.le(range_end,range_limit)\n  branch bounded_end extent(range_map,range_start,range_end,range_capacity) invalid()\nblock extent(extent_map:mutbuf,extent_start:u64,extent_end:u64,extent_capacity:usize)\n  word_padding:u64 = const() {\"value\":63}\n  padded_end:u64 = int.add.wrap(extent_end,word_padding)\n  word_shift:u64 = const() {\"value\":6}\n  word_count:u64 = int.shr.checked(padded_end,word_shift)\n  word_bytes:u64 = const() {\"value\":8}\n  required_bytes:u64 = int.mul.wrap(word_count,word_bytes)\n  available_bytes:u64 = int.cast(extent_capacity) {\"mode\":\"wrap\"}\n  complete_extent:bool = compare.le(required_bytes,available_bytes)\n  branch complete_extent masks(extent_map,extent_start,extent_end) invalid()\nblock masks(mask_map:mutbuf,mask_start:u64,mask_end:u64)\n  end_decrement:u64 = const() {\"value\":1}\n  last_bit:u64 = int.sub.wrap(mask_end,end_decrement)\n  byte_shift:u64 = const() {\"value\":3}\n  bit_index_mask:u64 = const() {\"value\":7}\n  full_byte_mask:u64 = const() {\"value\":255}\n  first_byte:u64 = int.shr.checked(mask_start,byte_shift)\n  last_byte:u64 = int.shr.checked(last_bit,byte_shift)\n  first_bit_index:u64 = bit.and(mask_start,bit_index_mask)\n  last_bit_index:u64 = bit.and(last_bit,bit_index_mask)\n  shifted_first_mask:u64 = int.shl.checked(full_byte_mask,first_bit_index)\n  first_byte_mask:u64 = bit.and(shifted_first_mask,full_byte_mask)\n  trailing_shift:u64 = int.sub.wrap(bit_index_mask,last_bit_index)\n  last_byte_mask:u64 = int.shr.checked(full_byte_mask,trailing_shift)\n  one_byte_only:bool = compare.eq(first_byte,last_byte)\n  branch one_byte_only single_write(mask_map,first_byte,first_byte_mask,last_byte_mask) head_write(mask_map,first_byte,last_byte,first_byte_mask,last_byte_mask)\nblock single_write(single_map:mutbuf,single_index:u64,single_front:u64,single_back:u64)\n  single_mask:u64 = bit.and(single_front,single_back)\n  single_offset:usize = int.cast(single_index) {\"mode\":\"wrap\"}\n  single_old_byte:u8 = buffer.load(single_map,single_offset)\n  single_old_word:u64 = int.cast(single_old_byte) {\"mode\":\"wrap\"}\n  single_changed:u64 = bit.or(single_old_word,single_mask)\n  single_new_byte:u8 = int.cast(single_changed) {\"mode\":\"wrap\"}\n  _ = buffer.store(single_map,single_offset,single_new_byte)\n  jump success()\nblock head_write(head_map:mutbuf,head_index:u64,head_last:u64,head_front_mask:u64,head_tail_mask:u64)\n  head_offset:usize = int.cast(head_index) {\"mode\":\"wrap\"}\n  head_old_byte:u8 = buffer.load(head_map,head_offset)\n  head_old_word:u64 = int.cast(head_old_byte) {\"mode\":\"wrap\"}\n  head_changed:u64 = bit.or(head_old_word,head_front_mask)\n  head_new_byte:u8 = int.cast(head_changed) {\"mode\":\"wrap\"}\n  _ = buffer.store(head_map,head_offset,head_new_byte)\n  head_one:u64 = const() {\"value\":1}\n  head_next:u64 = int.add.wrap(head_index,head_one)\n  head_fill:u8 = const() {\"value\":255}\n  middle_exists:bool = compare.lt(head_next,head_last)\n  branch middle_exists middle_write(head_map,head_next,head_last,head_tail_mask,head_fill,head_one) tail_write(head_map,head_last,head_tail_mask)\nblock middle_write(middle_map:mutbuf,middle_index:u64,middle_last:u64,middle_tail_mask:u64,middle_fill:u8,middle_one:u64)\n  middle_offset:usize = int.cast(middle_index) {\"mode\":\"wrap\"}\n  _ = buffer.store(middle_map,middle_offset,middle_fill)\n  middle_next:u64 = int.add.wrap(middle_index,middle_one)\n  middle_more:bool = compare.lt(middle_next,middle_last)\n  branch middle_more middle_write(middle_map,middle_next,middle_last,middle_tail_mask,middle_fill,middle_one) tail_write(middle_map,middle_last,middle_tail_mask)\nblock tail_write(tail_map:mutbuf,tail_index:u64,tail_mask:u64)\n  tail_offset:usize = int.cast(tail_index) {\"mode\":\"wrap\"}\n  tail_old_byte:u8 = buffer.load(tail_map,tail_offset)\n  tail_old_word:u64 = int.cast(tail_old_byte) {\"mode\":\"wrap\"}\n  tail_changed:u64 = bit.or(tail_old_word,tail_mask)\n  tail_new_byte:u8 = int.cast(tail_changed) {\"mode\":\"wrap\"}\n  _ = buffer.store(tail_map,tail_offset,tail_new_byte)\n  jump success()\nblock success()\n  success_code:u64 = const() {\"value\":0}\n  ret(success_code)\nblock invalid()\n  invalid_code:u64 = const() {\"value\":18446744073709551594}\n  ret(invalid_code)\nend\nfn native_linux_bitmap_clear64_v1(bitmap:mutbuf,raw_start:u64,raw_count:u64) -> (u64) effects(read,write,trap) entry(start)\nblock start(bitmap:mutbuf,raw_start:u64,raw_count:u64)\n  capture_size:usize = buffer.len(bitmap)\n  capture_limit:usize = const() {\"value\":4096}\n  bounded_capture:bool = compare.le(capture_size,capture_limit)\n  branch bounded_capture normalize(bitmap,raw_start,raw_count,capture_size) invalid()\nblock normalize(normal_map:mutbuf,normal_raw_start:u64,normal_raw_count:u64,normal_capacity:usize)\n  unsigned_int_mask:u64 = const() {\"value\":4294967295}\n  normalized_start:u64 = bit.and(normal_raw_start,unsigned_int_mask)\n  normalized_count:u64 = bit.and(normal_raw_count,unsigned_int_mask)\n  empty_count:u64 = const() {\"value\":0}\n  is_empty:bool = compare.eq(normalized_count,empty_count)\n  branch is_empty success() check_end(normal_map,normalized_start,normalized_count,normal_capacity)\nblock check_end(range_map:mutbuf,range_start:u64,range_count:u64,range_capacity:usize)\n  range_end:u64 = int.add.wrap(range_start,range_count)\n  range_limit:u64 = const() {\"value\":32768}\n  bounded_end:bool = compare.le(range_end,range_limit)\n  branch bounded_end extent(range_map,range_start,range_end,range_capacity) invalid()\nblock extent(extent_map:mutbuf,extent_start:u64,extent_end:u64,extent_capacity:usize)\n  word_padding:u64 = const() {\"value\":63}\n  padded_end:u64 = int.add.wrap(extent_end,word_padding)\n  word_shift:u64 = const() {\"value\":6}\n  word_count:u64 = int.shr.checked(padded_end,word_shift)\n  word_bytes:u64 = const() {\"value\":8}\n  required_bytes:u64 = int.mul.wrap(word_count,word_bytes)\n  available_bytes:u64 = int.cast(extent_capacity) {\"mode\":\"wrap\"}\n  complete_extent:bool = compare.le(required_bytes,available_bytes)\n  branch complete_extent masks(extent_map,extent_start,extent_end) invalid()\nblock masks(mask_map:mutbuf,mask_start:u64,mask_end:u64)\n  end_decrement:u64 = const() {\"value\":1}\n  last_bit:u64 = int.sub.wrap(mask_end,end_decrement)\n  byte_shift:u64 = const() {\"value\":3}\n  bit_index_mask:u64 = const() {\"value\":7}\n  full_byte_mask:u64 = const() {\"value\":255}\n  first_byte:u64 = int.shr.checked(mask_start,byte_shift)\n  last_byte:u64 = int.shr.checked(last_bit,byte_shift)\n  first_bit_index:u64 = bit.and(mask_start,bit_index_mask)\n  last_bit_index:u64 = bit.and(last_bit,bit_index_mask)\n  shifted_first_mask:u64 = int.shl.checked(full_byte_mask,first_bit_index)\n  first_byte_mask:u64 = bit.and(shifted_first_mask,full_byte_mask)\n  trailing_shift:u64 = int.sub.wrap(bit_index_mask,last_bit_index)\n  last_byte_mask:u64 = int.shr.checked(full_byte_mask,trailing_shift)\n  one_byte_only:bool = compare.eq(first_byte,last_byte)\n  branch one_byte_only single_write(mask_map,first_byte,first_byte_mask,last_byte_mask) head_write(mask_map,first_byte,last_byte,first_byte_mask,last_byte_mask)\nblock single_write(single_map:mutbuf,single_index:u64,single_front:u64,single_back:u64)\n  single_mask:u64 = bit.and(single_front,single_back)\n  single_offset:usize = int.cast(single_index) {\"mode\":\"wrap\"}\n  single_old_byte:u8 = buffer.load(single_map,single_offset)\n  single_old_word:u64 = int.cast(single_old_byte) {\"mode\":\"wrap\"}\n  single_inverse:u64 = bit.not(single_mask)\n  single_changed:u64 = bit.and(single_old_word,single_inverse)\n  single_new_byte:u8 = int.cast(single_changed) {\"mode\":\"wrap\"}\n  _ = buffer.store(single_map,single_offset,single_new_byte)\n  jump success()\nblock head_write(head_map:mutbuf,head_index:u64,head_last:u64,head_front_mask:u64,head_tail_mask:u64)\n  head_offset:usize = int.cast(head_index) {\"mode\":\"wrap\"}\n  head_old_byte:u8 = buffer.load(head_map,head_offset)\n  head_old_word:u64 = int.cast(head_old_byte) {\"mode\":\"wrap\"}\n  head_inverse:u64 = bit.not(head_front_mask)\n  head_changed:u64 = bit.and(head_old_word,head_inverse)\n  head_new_byte:u8 = int.cast(head_changed) {\"mode\":\"wrap\"}\n  _ = buffer.store(head_map,head_offset,head_new_byte)\n  head_one:u64 = const() {\"value\":1}\n  head_next:u64 = int.add.wrap(head_index,head_one)\n  head_fill:u8 = const() {\"value\":0}\n  middle_exists:bool = compare.lt(head_next,head_last)\n  branch middle_exists middle_write(head_map,head_next,head_last,head_tail_mask,head_fill,head_one) tail_write(head_map,head_last,head_tail_mask)\nblock middle_write(middle_map:mutbuf,middle_index:u64,middle_last:u64,middle_tail_mask:u64,middle_fill:u8,middle_one:u64)\n  middle_offset:usize = int.cast(middle_index) {\"mode\":\"wrap\"}\n  _ = buffer.store(middle_map,middle_offset,middle_fill)\n  middle_next:u64 = int.add.wrap(middle_index,middle_one)\n  middle_more:bool = compare.lt(middle_next,middle_last)\n  branch middle_more middle_write(middle_map,middle_next,middle_last,middle_tail_mask,middle_fill,middle_one) tail_write(middle_map,middle_last,middle_tail_mask)\nblock tail_write(tail_map:mutbuf,tail_index:u64,tail_mask:u64)\n  tail_offset:usize = int.cast(tail_index) {\"mode\":\"wrap\"}\n  tail_old_byte:u8 = buffer.load(tail_map,tail_offset)\n  tail_old_word:u64 = int.cast(tail_old_byte) {\"mode\":\"wrap\"}\n  tail_inverse:u64 = bit.not(tail_mask)\n  tail_changed:u64 = bit.and(tail_old_word,tail_inverse)\n  tail_new_byte:u8 = int.cast(tail_changed) {\"mode\":\"wrap\"}\n  _ = buffer.store(tail_map,tail_offset,tail_new_byte)\n  jump success()\nblock success()\n  success_code:u64 = const() {\"value\":0}\n  ret(success_code)\nblock invalid()\n  invalid_code:u64 = const() {\"value\":18446744073709551594}\n  ret(invalid_code)\nend\n"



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
    require(counts == {"functions": 4, "blocks": 44, "instructions": 298},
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
