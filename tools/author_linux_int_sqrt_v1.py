"""Author two supplied-word Linux integer-square-root profiles from fixed sources."""
from __future__ import annotations
import argparse
import hashlib
import json
import re
import stat
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE_REL = "src/linux_int_sqrt_v1.hepta"
ABI_REL = "compatibility/native-linux-int-sqrt-v1-abi.json"
LOCK_REL = "compatibility/native-linux-int-sqrt-v1-linux-source-lock.json"
PROFILE = "hepta.hia.program.disjoint.v1"
LINUX_COMMIT = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
HEADER = "tests/linux_reference/int_sqrt_locked/lib/math/int_sqrt.c"
MATH_HEADER = "tests/linux_reference/int_sqrt_locked/include/linux/math.h"
PROFILE_LOCK = "compatibility/hia-link-disjoint-toolchain-lock.json"
FIXTURES = "tests/fixtures/linux_int_sqrt_v1/"
COMPILER_FIXTURES = "tests/fixtures/linux_hweight_v1/"
LITERALS = FIXTURES + "literals.py.txt"
VM_PARENT = FIXTURES + "typed-parent.py.txt"
VM_LINEAGE = FIXTURES + "typed-whole-inverse.json"
PINS = json.loads(r'''[
  {
    "path": "tests/linux_reference/int_sqrt_locked/lib/math/int_sqrt.c",
    "origin_path": "lib/math/int_sqrt.c",
    "repository": "torvalds/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "source_url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/lib/math/int_sqrt.c",
    "bytes": 1179,
    "sha256": "a51e271e78ec485015762a62838c2919a050b1fceb9cf6d0e306558ab97ff846",
    "git_blob": "a8170bb9142f396263a4164db4d83ba56665bdef",
    "mode": 420,
    "mode_scope": "required local source-data mode; measured during future preparation",
    "reuse_existing_published_data": false
  },
  {
    "path": "tests/linux_reference/int_sqrt_locked/include/linux/math.h",
    "origin_path": "include/linux/math.h",
    "repository": "torvalds/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "source_url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/math.h",
    "bytes": 6091,
    "sha256": "e0437f2850ef21b25d7f574830d2213cfc97441883624577d7bf1fd7e61adcf1",
    "git_blob": "1e8fb3efbc8ce9099e11f43db6ff3088f1570e46",
    "mode": 420,
    "mode_scope": "required local source-data mode; measured during future preparation",
    "reuse_existing_published_data": false
  },
  {
    "path": "tests/linux_reference/hweight_locked/include/linux/bitops.h",
    "origin_path": "include/linux/bitops.h",
    "repository": "torvalds/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "source_url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/bitops.h",
    "bytes": 10494,
    "sha256": "fdee528a2e2a17a568d305dd40cfa6f1bea510e155a0ed32df53bfda47a45209",
    "git_blob": "657eab2725ceff50516fd807458620c5ea5a1b86",
    "mode": 420,
    "mode_scope": "required local source-data mode; measured during future preparation",
    "reuse_existing_published_data": true
  },
  {
    "path": "tests/linux_reference/hweight_locked/arch/x86/include/asm/bitops.h",
    "origin_path": "arch/x86/include/asm/bitops.h",
    "repository": "torvalds/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "source_url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/include/asm/bitops.h",
    "bytes": 11342,
    "sha256": "90f9020b5b66d4d042cee0ed601133d77b27878fb2c839e8fe79fc36e58d7008",
    "git_blob": "c2ce213f2b9bf66960fe9ad9884b312875389db2",
    "mode": 420,
    "mode_scope": "required local source-data mode; measured during future preparation",
    "reuse_existing_published_data": true
  },
  {
    "path": "tests/linux_reference/int_sqrt_locked/include/asm-generic/bitops/__fls.h",
    "origin_path": "include/asm-generic/bitops/__fls.h",
    "repository": "torvalds/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "source_url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/asm-generic/bitops/__fls.h",
    "bytes": 1038,
    "sha256": "47f63d0e7220ccc8fb9fe469f2abbb315ae199870271685475e8a55b3e67ac6e",
    "git_blob": "35f33780ca6c37275b71db029b27b8c1d2f8968b",
    "mode": 420,
    "mode_scope": "required local source-data mode; measured during future preparation",
    "reuse_existing_published_data": false
  },
  {
    "path": "tests/linux_reference/int_sqrt_locked/include/asm-generic/bitops/fls.h",
    "origin_path": "include/asm-generic/bitops/fls.h",
    "repository": "torvalds/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "source_url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/asm-generic/bitops/fls.h",
    "bytes": 781,
    "sha256": "2a71e4c1b26cf8f4e186cea28779625b42d7ecf425a521ee974ef61c30fdd5ba",
    "git_blob": "8eed3437edb95c1c4b2427efdec726e60847175f",
    "mode": 420,
    "mode_scope": "required local source-data mode; measured during future preparation",
    "reuse_existing_published_data": false
  },
  {
    "path": "tests/linux_reference/int_sqrt_locked/include/asm-generic/bitops/fls64.h",
    "origin_path": "include/asm-generic/bitops/fls64.h",
    "repository": "torvalds/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "source_url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/asm-generic/bitops/fls64.h",
    "bytes": 900,
    "sha256": "d6d7e4f1c5de8625766f3ca9c1a15e6bbf846c9ef97084f647f5df92fc827033",
    "git_blob": "b5f58dd261a3707df3a69a04fb6d1b5c8e04a43c",
    "mode": 420,
    "mode_scope": "required local source-data mode; measured during future preparation",
    "reuse_existing_published_data": false
  },
  {
    "path": "tests/linux_reference/int_sqrt_locked/include/linux/limits.h",
    "origin_path": "include/linux/limits.h",
    "repository": "torvalds/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "source_url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/limits.h",
    "bytes": 809,
    "sha256": "0ed7dfdba324e0ce1fc732cd580338a2535727cc6a2103af9fbe027601092e33",
    "git_blob": "38eb7f6f7e880125ca0afb02f71d4d440b87e8a9",
    "mode": 420,
    "mode_scope": "required local source-data mode; measured during future preparation",
    "reuse_existing_published_data": false
  },
  {
    "path": "tests/linux_reference/int_sqrt_locked/include/vdso/limits.h",
    "origin_path": "include/vdso/limits.h",
    "repository": "torvalds/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "source_url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/vdso/limits.h",
    "bytes": 564,
    "sha256": "653708a73389bd7a9ef4dd85acf45f19227ac60f2dc133d6285af29cff774544",
    "git_blob": "0197888ad0e00b2f853d3f25ffa764f61cca7385",
    "mode": 420,
    "mode_scope": "required local source-data mode; measured during future preparation",
    "reuse_existing_published_data": false
  },
  {
    "path": "tests/linux_reference/hweight_locked/include/linux/types.h",
    "origin_path": "include/linux/types.h",
    "repository": "torvalds/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "source_url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/types.h",
    "bytes": 7039,
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6",
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420,
    "mode_scope": "required local source-data mode; measured during future preparation",
    "reuse_existing_published_data": true
  },
  {
    "path": "tests/linux_reference/hweight_locked/include/uapi/linux/types.h",
    "origin_path": "include/uapi/linux/types.h",
    "repository": "torvalds/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "source_url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/linux/types.h",
    "bytes": 2035,
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd",
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
    "mode": 420,
    "mode_scope": "required local source-data mode; measured during future preparation",
    "reuse_existing_published_data": true
  },
  {
    "path": "tests/linux_reference/hweight_locked/include/asm-generic/int-ll64.h",
    "origin_path": "include/asm-generic/int-ll64.h",
    "repository": "torvalds/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "source_url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/asm-generic/int-ll64.h",
    "bytes": 863,
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a",
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807",
    "mode": 420,
    "mode_scope": "required local source-data mode; measured during future preparation",
    "reuse_existing_published_data": true
  },
  {
    "path": "tests/linux_reference/hweight_locked/include/uapi/asm-generic/int-ll64.h",
    "origin_path": "include/uapi/asm-generic/int-ll64.h",
    "repository": "torvalds/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "source_url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/asm-generic/int-ll64.h",
    "bytes": 879,
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc",
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
    "mode": 420,
    "mode_scope": "required local source-data mode; measured during future preparation",
    "reuse_existing_published_data": true
  },
  {
    "path": "tests/linux_reference/hweight_locked/include/uapi/asm-generic/types.h",
    "origin_path": "include/uapi/asm-generic/types.h",
    "repository": "torvalds/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "source_url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/asm-generic/types.h",
    "bytes": 248,
    "sha256": "e768a8355242ccf2c18e629ff7cebd9cbeda19e7f6823e16f163efa02ce29d35",
    "git_blob": "7ad4dd01b8bf06ea32de159e04ab96bf2396dec0",
    "mode": 420,
    "mode_scope": "required local source-data mode; measured during future preparation",
    "reuse_existing_published_data": true
  },
  {
    "path": "tests/linux_reference/hweight_locked/include/asm-generic/bitsperlong.h",
    "origin_path": "include/asm-generic/bitsperlong.h",
    "repository": "torvalds/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "source_url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/asm-generic/bitsperlong.h",
    "bytes": 1466,
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b",
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0",
    "mode": 420,
    "mode_scope": "required local source-data mode; measured during future preparation",
    "reuse_existing_published_data": true
  },
  {
    "path": "tests/linux_reference/hweight_locked/include/uapi/asm-generic/bitsperlong.h",
    "origin_path": "include/uapi/asm-generic/bitsperlong.h",
    "repository": "torvalds/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "source_url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/asm-generic/bitsperlong.h",
    "bytes": 1107,
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6",
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
    "mode": 420,
    "mode_scope": "required local source-data mode; measured during future preparation",
    "reuse_existing_published_data": true
  },
  {
    "path": "tests/linux_reference/hweight_locked/arch/x86/include/uapi/asm/bitsperlong.h",
    "origin_path": "arch/x86/include/uapi/asm/bitsperlong.h",
    "repository": "torvalds/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "source_url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/include/uapi/asm/bitsperlong.h",
    "bytes": 321,
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43",
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
    "mode": 420,
    "mode_scope": "required local source-data mode; measured during future preparation",
    "reuse_existing_published_data": true
  },
  {
    "path": "tests/fixtures/linux_hweight_v1/generate_hia_selfhost.py.txt",
    "origin_path": "tools/generate_hia_selfhost.py",
    "repository": "TrillionniumFoundation/Hepta",
    "commit": "f33d8da316de8fdf27b504371f1a5310997ff548",
    "mode": 420,
    "bytes": 86483,
    "sha256": "3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0",
    "git_blob": "5a509c2592420c6fcb869be2dc41da2e1630a419"
  },
  {
    "path": "tests/fixtures/linux_hweight_v1/hia_selfhost_effects.py.txt",
    "origin_path": "tools/hia_selfhost_effects.py",
    "repository": "TrillionniumFoundation/Hepta",
    "commit": "f33d8da316de8fdf27b504371f1a5310997ff548",
    "mode": 420,
    "bytes": 13948,
    "sha256": "7e4297659c6108767e593e43c36f247fb8dfd1b192b95e80ccea72ca0b9709cf",
    "git_blob": "63016aaf9a70f6c97c2fa4ada89c06da3a2e0f05"
  },
  {
    "path": "tests/fixtures/linux_hweight_v1/hia_selfhost_exports.py.txt",
    "origin_path": "tools/hia_selfhost_exports.py",
    "repository": "TrillionniumFoundation/Hepta",
    "commit": "f33d8da316de8fdf27b504371f1a5310997ff548",
    "mode": 420,
    "bytes": 6932,
    "sha256": "d429d405c30cdfda9c9ed8141591c9803cf2a5670459d7eecf34e85230537382",
    "git_blob": "59d0e454e7c562d962b821b5417b03de64dfaa0b"
  },
  {
    "path": "compatibility/hia-link-disjoint-toolchain-lock.json",
    "origin_path": "compatibility/hia-link-disjoint-toolchain-lock.json",
    "repository": "TrillionniumFoundation/HeptaKernel",
    "commit": "75c17b44fb77f648aaac4f55b44b4f057a26857b",
    "mode": 420,
    "bytes": 4436,
    "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04",
    "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f"
  },
  {
    "path": "tests/fixtures/linux_int_sqrt_v1/typed-parent.py.txt",
    "repository": "TrillionniumFoundation/HeptaKernel",
    "source_stage": "Immutable source/data ancestor or literal fixture; this leaf has not been executed.",
    "bytes": 12525,
    "sha256": "ebeb0a0ce499d858d5c704e6bd4bd98a19ecb8d39e8d852a02ff292284a6b1e8",
    "git_blob": "2ad646632fb785ad0b105103596a2380d41f731d",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_int_sqrt_v1/typed-whole-inverse.json",
    "repository": "TrillionniumFoundation/HeptaKernel",
    "source_stage": "Immutable source/data ancestor or literal fixture; this leaf has not been executed.",
    "bytes": 17651,
    "sha256": "d2c8afa7589771da2ecbbd336d3b7a464b5c74588c61c62de526c9ec2f844964",
    "git_blob": "442b9804e0c3da53ca00c2164b9ecf02dbccdae2",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_int_sqrt_v1/literals.py.txt",
    "repository": "TrillionniumFoundation/HeptaKernel",
    "source_stage": "Immutable source/data ancestor or literal fixture; this leaf has not been executed.",
    "bytes": 7563,
    "sha256": "ab310bc3612dc7af42723d808743835f32c26eed72c36bf442534b150a2c230b",
    "git_blob": "235dd03617ccc25b4643fcca10ef66096a1faee7",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_int_sqrt_v1/author-parent.py.txt",
    "repository": "TrillionniumFoundation/HeptaKernel",
    "source_stage": "Immutable source/data ancestor or literal fixture; this leaf has not been executed.",
    "bytes": 26472,
    "sha256": "f4fe61aaaa3f5e07d585a7e543157fc81c64dc2ae813a6ba62006d3b1f320bb8",
    "git_blob": "e240982cfd3592aad2b83033c1dbe4c254c4619c",
    "mode": 420
  }
]''')
WIDTHS = (32, 64)
EXPORTS = tuple("native_linux_int_sqrt" + str(width) + "_v1" for width in WIDTHS)
NEW_INPUTS = (
    SOURCE_REL, ABI_REL, LOCK_REL, "tools/author_linux_int_sqrt_v1.py",
    "tests/linux_int_sqrt_v1_reference.py", "tests/linux_int_sqrt_v1_cases.py",
    "tests/linux_int_sqrt_v1_text.py", "tests/test_linux_int_sqrt_v1.py",
    "docs/native-linux-int-sqrt-v1.md",
)
EXPECTED_DEFINITIONS = json.loads(r'''{
  "int_sqrt": {
    "path": "tests/linux_reference/int_sqrt_locked/lib/math/int_sqrt.c",
    "signature": "unsigned long int_sqrt(unsigned long x)",
    "text": "unsigned long int_sqrt(unsigned long x)\n{\n\tunsigned long b, m, y = 0;\n\n\tif (x <= 1)\n\t\treturn x;\n\n\tm = 1UL << (__fls(x) & ~1UL);\n\twhile (m != 0) {\n\t\tb = y + m;\n\t\ty >>= 1;\n\n\t\tif (x >= b) {\n\t\t\tx -= b;\n\t\t\ty += m;\n\t\t}\n\t\tm >>= 2;\n\t}\n\n\treturn y;\n}"
  },
  "int_sqrt64_ilp32": {
    "path": "tests/linux_reference/int_sqrt_locked/lib/math/int_sqrt.c",
    "signature": "u32 int_sqrt64(u64 x)",
    "text": "u32 int_sqrt64(u64 x)\n{\n\tu64 b, m, y = 0;\n\n\tif (x <= ULONG_MAX)\n\t\treturn int_sqrt((unsigned long) x);\n\n\tm = 1ULL << ((fls64(x) - 1) & ~1ULL);\n\twhile (m != 0) {\n\t\tb = y + m;\n\t\ty >>= 1;\n\n\t\tif (x >= b) {\n\t\t\tx -= b;\n\t\t\ty += m;\n\t\t}\n\t\tm >>= 2;\n\t}\n\n\treturn y;\n}"
  },
  "int_sqrt64_lp64_inline": {
    "path": "tests/linux_reference/int_sqrt_locked/include/linux/math.h",
    "signature": "static inline u32 int_sqrt64(u64 x)",
    "text": "static inline u32 int_sqrt64(u64 x)\n{\n\treturn (u32)int_sqrt(x);\n}"
  }
}''')
DECLARATION_CONTEXT = json.loads(r'''"unsigned long int_sqrt(unsigned long);\n\n#if BITS_PER_LONG < 64\nu32 int_sqrt64(u64 x);\n#else\nstatic inline u32 int_sqrt64(u64 x)\n{\n\treturn (u32)int_sqrt(x);\n}\n#endif\n"''')
HIA_SOURCE = r'''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_int_sqrt32_v1,native_linux_int_sqrt64_v1)
fn native_linux_int_sqrt32_v1(value:u64) -> (u64) effects(trap) entry(start)
block start(value:u64)
  word_mask:u64 = const() {"value":4294967295}
  normalized:u64 = bit.and(value,word_mask)
  initial_power:u64 = const() {"value":1073741824}
  initial_result:u64 = const() {"value":0}
  jump loop(normalized,initial_result,initial_power)
block loop(loop_x:u64,loop_y:u64,loop_m:u64)
  loop_zero:u64 = const() {"value":0}
  more:bool = compare.gt(loop_m,loop_zero)
  branch more step(loop_x,loop_y,loop_m) done(loop_y)
block step(step_x:u64,step_y:u64,step_m:u64)
  trial:u64 = int.add.wrap(step_y,step_m)
  one:u64 = const() {"value":1}
  half:u64 = int.shr.checked(step_y,one)
  take:bool = compare.ge(step_x,trial)
  branch take subtract(step_x,half,step_m,trial) skip(step_x,half,step_m)
block subtract(sub_x:u64,sub_y:u64,sub_m:u64,sub_trial:u64)
  remainder:u64 = int.sub.wrap(sub_x,sub_trial)
  next_y:u64 = int.add.wrap(sub_y,sub_m)
  two:u64 = const() {"value":2}
  next_m:u64 = int.shr.checked(sub_m,two)
  jump loop(remainder,next_y,next_m)
block skip(skip_x:u64,skip_y:u64,skip_m:u64)
  skip_two:u64 = const() {"value":2}
  skip_next_m:u64 = int.shr.checked(skip_m,skip_two)
  jump loop(skip_x,skip_y,skip_next_m)
block done(done_y:u64)
  ret(done_y)
end
fn native_linux_int_sqrt64_v1(value:u64) -> (u64) effects(trap) entry(start)
block start(value:u64)
  word_mask:u64 = const() {"value":18446744073709551615}
  normalized:u64 = bit.and(value,word_mask)
  initial_power:u64 = const() {"value":4611686018427387904}
  initial_result:u64 = const() {"value":0}
  jump loop(normalized,initial_result,initial_power)
block loop(loop_x:u64,loop_y:u64,loop_m:u64)
  loop_zero:u64 = const() {"value":0}
  more:bool = compare.gt(loop_m,loop_zero)
  branch more step(loop_x,loop_y,loop_m) done(loop_y)
block step(step_x:u64,step_y:u64,step_m:u64)
  trial:u64 = int.add.wrap(step_y,step_m)
  one:u64 = const() {"value":1}
  half:u64 = int.shr.checked(step_y,one)
  take:bool = compare.ge(step_x,trial)
  branch take subtract(step_x,half,step_m,trial) skip(step_x,half,step_m)
block subtract(sub_x:u64,sub_y:u64,sub_m:u64,sub_trial:u64)
  remainder:u64 = int.sub.wrap(sub_x,sub_trial)
  next_y:u64 = int.add.wrap(sub_y,sub_m)
  two:u64 = const() {"value":2}
  next_m:u64 = int.shr.checked(sub_m,two)
  jump loop(remainder,next_y,next_m)
block skip(skip_x:u64,skip_y:u64,skip_m:u64)
  skip_two:u64 = const() {"value":2}
  skip_next_m:u64 = int.shr.checked(skip_m,skip_two)
  jump loop(skip_x,skip_y,skip_next_m)
block done(done_y:u64)
  ret(done_y)
end
'''

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def json_bytes(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()

def source_paths():
    paths = [row["path"] for row in PINS] + list(NEW_INPUTS)
    assert len(paths) == len(set(paths)) == 34
    return tuple(sorted(paths))

def read_pins(root=ROOT):
    result = {}
    for row in PINS:
        path = root / row["path"]
        state = path.lstat()
        if not stat.S_ISREG(state.st_mode) or path.is_symlink():
            raise ValueError("regular pinned file required: " + row["path"])
        raw = path.read_bytes()
        if identity(raw) != {key: row[key] for key in ("bytes", "sha256", "git_blob")}:
            raise ValueError("pinned input changed: " + row["path"])
        if stat.S_IMODE(state.st_mode) != row["mode"]:
            raise ValueError("pinned mode changed: " + row["path"])
        result[row["path"]] = raw
    return result

def linux_definitions(inputs):
    result = {}
    for name, expected in EXPECTED_DEFINITIONS.items():
        text = inputs[expected["path"]].decode("ascii")
        pattern = r"^" + re.escape(expected["signature"]) + r"\n\{\n.*?^\}"
        rows = re.findall(pattern, text, re.M | re.S)
        if rows != [expected["text"]]:
            raise ValueError("complete Linux definition changed: " + name)
        result[name] = rows[0]
    header = inputs[HEADER].decode("ascii")
    math_header = inputs[MATH_HEADER].decode("ascii")
    if header.count("#if BITS_PER_LONG < 64") != 1 or math_header.count(DECLARATION_CONTEXT) != 1:
        raise ValueError("exact32/64-bit declaration and definition conditions")
    if "#if BITS_PER_LONG < 64\n/**\n * int_sqrt64" not in header:
        raise ValueError("out-of-line int_sqrt64 is32-bit only")
    types = inputs["tests/linux_reference/hweight_locked/include/uapi/asm-generic/int-ll64.h"].decode("ascii")
    for declaration in ("typedef unsigned int __u32;", "typedef unsigned long long __u64;"):
        if declaration not in types:
            raise ValueError("fixed unsigned32/64 types")
    word = inputs["tests/linux_reference/hweight_locked/include/asm-generic/bitsperlong.h"].decode("ascii")
    if "#ifdef CONFIG_64BIT\n#define BITS_PER_LONG 64\n#else\n#define BITS_PER_LONG 32" not in word:
        raise ValueError("both fixed unsigned-long widths")
    abi_word = inputs["tests/linux_reference/hweight_locked/arch/x86/include/uapi/asm/bitsperlong.h"].decode("ascii")
    if "#if defined(__x86_64__) && !defined(__ILP32__)" not in abi_word:
        raise ValueError("fixed x86 unsigned-long ABI distinction")
    limits = inputs["tests/linux_reference/int_sqrt_locked/include/vdso/limits.h"].decode("ascii")
    if "#define ULONG_MAX\t(~0UL)" not in limits:
        raise ValueError("unsigned-long maximum")
    fls = inputs["tests/linux_reference/int_sqrt_locked/include/asm-generic/bitops/fls64.h"].decode("ascii")
    if "#if BITS_PER_LONG == 32" not in fls or "#elif BITS_PER_LONG == 64" not in fls or "return __fls(x) + 1;" not in fls:
        raise ValueError("fixed highest-set-bit conventions")
    compiler = inputs[COMPILER_FIXTURES + "generate_hia_selfhost.py.txt"].decode("ascii")
    if '"u64": 1' not in compiler:
        raise ValueError("existing scalar code")
    for op in ("int.add.wrap", "int.sub.wrap", "bit.and", "int.shr.checked", "compare.gt", "compare.ge"):
        if ("@" + op + "@") not in compiler or ("'" + op + "'") not in compiler:
            raise ValueError("locked compiler scalar operation: " + op)
    effects = inputs[COMPILER_FIXTURES + "hia_selfhost_effects.py.txt"].decode("ascii")
    if '"int.shr.checked": 8' not in effects or "def require_effects(" not in effects:
        raise ValueError("unchanged checked-shift effect obligation")
    return result

def render():
    source = HIA_SOURCE.encode("ascii")
    assert b"\n\n" not in source and source.endswith(b"end\n")
    return source

def make_lock(inputs):
    definitions = linux_definitions(inputs)
    return {
        "schema": "heptakernel.linux-int-sqrt-v1-source-lock.v1",
        "repository": "torvalds/linux", "commit": LINUX_COMMIT,
        "selection": {
            "word_profiles": [32, 64],
            "int_sqrt": "unsigned long parameter/result;32-bit and64-bit value semantics are modeled separately",
            "int_sqrt64_out_of_line": "lib/math/int_sqrt.c under BITS_PER_LONG<64, with u64 input and u32 result",
            "int_sqrt64_inline": "include/linux/math.h under BITS_PER_LONG>=64, returning(u32)int_sqrt(x)",
            "native_32bit_abi_execution": False,
        },
        "scope": "Complete original definitions and exact declaration conditionals with17 selected integer/bit-scan/header evidence files; not a recursive C, assembly or Kconfig closure.",
        "files": [{**row, "local_path": row["path"]} for row in PINS if row["repository"] == "torvalds/linux"],
        "definitions": {name: {"text": body, **identity(body.encode("ascii"))}
                        for name, body in definitions.items()},
        "declaration_context": {"text": DECLARATION_CONTEXT,
                                **identity(DECLARATION_CONTEXT.encode("ascii"))},
        "equivalence": "Fixed16/32-round loops insert only leading y=0 skip rounds before the C-selected highest power of four; x=0/1 is covered without evaluating __fls(0).",
    }

def make_abi():
    source = render()
    exports = []
    for width, name in zip(WIDTHS, EXPORTS):
        bindings = (["int_sqrt when unsigned long is32 bits"] if width == 32 else
                    ["int_sqrt when unsigned long is64 bits",
                     "int_sqrt64 out-of-line when BITS_PER_LONG<64",
                     "int_sqrt64 inline when BITS_PER_LONG>=64"])
        exports.append({"name": name, "linux_name": "int_sqrt" if width == 32 else "int_sqrt64",
                        "linux_bindings": bindings,
                        "parameters": ["value:u64"], "parameter_codes": [1],
                        "scalar_register_words": 1, "result": "u64", "result_code": 1,
                        "effects": ["trap"], "effect_mask": 8, "metadata_contract": 1,
                        "selected_bits": width, "result_range": [0, (1 << (width // 2)) - 1],
                        "fixed_rounds": width // 2})
    return {
        "schema": "heptakernel.native-linux-int-sqrt-v1-abi.v1", "source": SOURCE_REL,
        "source_identity": identity(source), "profile": PROFILE, "metadata_contract": 1,
        "linux_reference": {"commit": LINUX_COMMIT, "lock": LOCK_REL},
        "linux_source_lock": LOCK_REL, "export_count": 2, "exports": exports,
        "import_count": 0, "imports": [], "buffers": 0, "state": 0,
        "record_count_expected": 2, "metadata_bytes_expected": 32 + 320 * 2,
        "relocations_expected": 0,
        "input_domain": "Every exact raw u64 word. Profile32 normalizes to low32 once; profile64 retains the entire word.",
        "output_encoding": "The floor square root is zero-extended integer data, never errno or bool. The full64 profile returns at most4294967295, so the original u32 cast is exact.",
        "arithmetic": "Canonical guarded subtraction and partial-root additions never wrap; explicit u64 wrap operations match the exact integer invariant x=n-R^2 and y=2*R*2^k.",
        "effect_contract": "Both checked right shifts have constant amounts1 or2 and require unchanged trap effect8. Every canonical input returns; no memory is read or written.",
        "fixed_rounds": {"32": 16, "64": 32},
        "instruction_bound": {"formula": "9+11*N+2*popcount(result), N=word_bits/2",
                              "maximum32": 217, "maximum64": 425, "interpreter_fuel_limit": 512},
        "source_counts": {"functions": len(re.findall(rb"(?m)^fn ", source)),
                          "blocks": len(re.findall(rb"(?m)^block ", source)),
                          "instructions": sum(line.startswith(b"  ") for line in source.splitlines())},
        "source_only_profiles": "The32-bit wrapper is a numeric C-conversion model, not an executed32-bit native ABI.",
        "default_runtime_integrated": False, "full_linux_acceptance": "HOLD",
        "qualification": {"stage": "source_only_candidate", "new_hia_compilations": 0,
                          "new_library_loads": 0, "new_native_calls": 0, "new_guest_boots": 0},
    }

def check(root=ROOT):
    inputs = read_pins(root)
    linux_definitions(inputs)
    lock = json.loads(inputs[PROFILE_LOCK])
    if lock["profile"] != PROFILE or lock["metadata_contract"] != 1 or lock["public_exports"] < 2:
        raise ValueError("unchanged profile capacity")
    abi = make_abi()
    if abi["source_counts"] != {"functions": 2, "blocks": 12, "instructions": 44}:
        raise ValueError("complete integer-square-root source count")
    for key, value in abi["source_counts"].items():
        if value > lock["link_payload_limits"][key]:
            raise ValueError("unchanged source capacity")
    expected = {SOURCE_REL: render(), ABI_REL: json_bytes(abi), LOCK_REL: json_bytes(make_lock(inputs))}
    for name, raw in expected.items():
        if (root / name).read_bytes() != raw:
            raise ValueError("authored file differs: " + name)
    source_inputs = {}
    for name in source_paths():
        path = root / name
        if not path.is_file() or path.is_symlink() or stat.S_IMODE(path.stat().st_mode) != 0o644:
            raise ValueError("exact source file/mode: " + name)
        source_inputs[name] = identity(path.read_bytes())
    return {"status": "SOURCE_BOUND", "source": identity(expected[SOURCE_REL]), "exports": list(EXPORTS),
            "source_counts": abi["source_counts"], "declared_inputs": len(source_paths()), "inputs": source_inputs,
            "new_hia_compilations": 0, "new_native_calls": 0, "new_library_loads": 0, "new_guest_boots": 0}

def emit(root=ROOT):
    inputs = read_pins(root)
    linux_definitions(inputs)
    for name, raw in ((SOURCE_REL, render()), (ABI_REL, json_bytes(make_abi())),
                      (LOCK_REL, json_bytes(make_lock(inputs)))):
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        path.chmod(0o644)
    return check(root)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--emit", action="store_true")
    args = parser.parse_args()
    print(json.dumps(emit(args.root) if args.emit else check(args.root), sort_keys=True))

if __name__ == "__main__":
    main()
