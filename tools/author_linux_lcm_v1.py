"""Author four supplied-word Linux LCM value profiles from fixed complete sources."""
from __future__ import annotations
import argparse
import hashlib
import json
import re
import stat
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE_REL = "src/linux_lcm_v1.hepta"
ABI_REL = "compatibility/native-linux-lcm-v1-abi.json"
LOCK_REL = "compatibility/native-linux-lcm-v1-linux-source-lock.json"
PROFILE = "hepta.hia.program.disjoint.v1"
LINUX_COMMIT = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
HEADER = "tests/linux_reference/lcm_locked/lib/math/gcd.c"
DECLARATION_HEADER = "tests/linux_reference/lcm_locked/include/linux/gcd.h"
LCM_HEADER = "tests/linux_reference/lcm_locked/lib/math/lcm.c"
LCM_DECLARATION_HEADER = "tests/linux_reference/lcm_locked/include/linux/lcm.h"
PROFILE_LOCK = "compatibility/hia-link-disjoint-toolchain-lock.json"
FIXTURES = "tests/fixtures/linux_lcm_v1/"
COMPILER_FIXTURES = "tests/fixtures/linux_hweight_v1/"
LITERALS = FIXTURES + "literals.py.txt"
VM_PARENT = FIXTURES + "typed-parent.py.txt"
VM_LINEAGE = FIXTURES + "typed-whole-inverse.json"
PINS = json.loads(r'''[
  {
    "path": "tests/linux_reference/lcm_locked/lib/math/gcd.c",
    "origin_path": "lib/math/gcd.c",
    "repository": "torvalds/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "source_url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/lib/math/gcd.c",
    "bytes": 1572,
    "sha256": "5e2ccd0128e6bf31d76c9c7c3bcba61392aa22688a22badf8b5cd2d8dcea8f79",
    "git_blob": "62efca6787aef244b769b82a28b36aa304db2104",
    "mode": 420,
    "reuse_existing_published_data": false,
    "mode_scope": "required source-data mode; to be measured only by a future staged preparation"
  },
  {
    "path": "tests/linux_reference/lcm_locked/include/linux/gcd.h",
    "origin_path": "include/linux/gcd.h",
    "repository": "torvalds/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "source_url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/gcd.h",
    "bytes": 268,
    "sha256": "ad6c13ab7fe1a1b7775903806108eec835ae6a49838b58574645058e7e026e93",
    "git_blob": "616e81a7f7e31d94dd809419b718b0eea1902cb7",
    "mode": 420,
    "reuse_existing_published_data": false,
    "mode_scope": "required source-data mode; to be measured only by a future staged preparation"
  },
  {
    "path": "tests/linux_reference/lcm_locked/include/linux/kernel.h",
    "origin_path": "include/linux/kernel.h",
    "repository": "torvalds/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "source_url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/kernel.h",
    "bytes": 6096,
    "sha256": "e68328a050fb0101556f4c2267bad00ee6a433942c31accee5f8a337a2fb44a8",
    "git_blob": "24414c79e59abec64ce4befc14db7f24b001ba92",
    "mode": 420,
    "reuse_existing_published_data": false,
    "mode_scope": "required source-data mode; to be measured only by a future staged preparation"
  },
  {
    "path": "tests/linux_reference/lcm_locked/include/linux/minmax.h",
    "origin_path": "include/linux/minmax.h",
    "repository": "torvalds/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "source_url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/minmax.h",
    "bytes": 10206,
    "sha256": "1bf125042d9ef0c1892a99d1db8daf85171dd21e2afbe7f99f60a2df97488aa9",
    "git_blob": "a0158db54a04117d2ce8a72f22dafc4df8299c3a",
    "mode": 420,
    "reuse_existing_published_data": false,
    "mode_scope": "required source-data mode; to be measured only by a future staged preparation"
  },
  {
    "path": "tests/linux_reference/lcm_locked/include/linux/jump_label.h",
    "origin_path": "include/linux/jump_label.h",
    "repository": "torvalds/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "source_url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/jump_label.h",
    "bytes": 16212,
    "sha256": "a300e656b7cf06558009abb64d407470b384929a9477a351fd0a4321434dc24c",
    "git_blob": "c95350a1098768790475f08a3a6f87d649a3eb2a",
    "mode": 420,
    "reuse_existing_published_data": false,
    "mode_scope": "required source-data mode; to be measured only by a future staged preparation"
  },
  {
    "path": "tests/linux_reference/lcm_locked/include/linux/compiler.h",
    "origin_path": "include/linux/compiler.h",
    "repository": "torvalds/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "source_url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/compiler.h",
    "bytes": 13352,
    "sha256": "7eeaa0a6fcc1839428b69ffb78b87d9580a5d2b2c81f0ee6b0797054b2ca72b7",
    "git_blob": "cb2f6050bdf7dcada93e394d3c5a06f3f666126c",
    "mode": 420,
    "reuse_existing_published_data": false,
    "mode_scope": "required source-data mode; to be measured only by a future staged preparation"
  },
  {
    "path": "tests/linux_reference/lcm_locked/include/linux/export.h",
    "origin_path": "include/linux/export.h",
    "repository": "torvalds/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "source_url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/export.h",
    "bytes": 2730,
    "sha256": "4ad93a3c87f955bad3fde700801cc787b9d50b30137e6db5aff45001fe678b9d",
    "git_blob": "a686fd0ba406509da5f397e3a415d05c5a051c0d",
    "mode": 420,
    "reuse_existing_published_data": false,
    "mode_scope": "required source-data mode; to be measured only by a future staged preparation"
  },
  {
    "path": "tests/linux_reference/lcm_locked/include/asm-generic/bitops/__ffs.h",
    "origin_path": "include/asm-generic/bitops/__ffs.h",
    "repository": "torvalds/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "source_url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/asm-generic/bitops/__ffs.h",
    "bytes": 895,
    "sha256": "1e7c8db53caf177033f9832966fd2eac8c9a834cc46ac717646359d6140b7939",
    "git_blob": "3a899c626fdc35d98a0aa3026a5196e87fdef6f6",
    "mode": 420,
    "reuse_existing_published_data": false,
    "mode_scope": "required source-data mode; to be measured only by a future staged preparation"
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
    "reuse_existing_published_data": true,
    "mode_scope": "required source-data mode; to be measured only by a future staged preparation"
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
    "reuse_existing_published_data": true,
    "mode_scope": "required source-data mode; to be measured only by a future staged preparation"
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
    "reuse_existing_published_data": true,
    "mode_scope": "required source-data mode; to be measured only by a future staged preparation"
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
    "reuse_existing_published_data": true,
    "mode_scope": "required source-data mode; to be measured only by a future staged preparation"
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
    "reuse_existing_published_data": true,
    "mode_scope": "required source-data mode; to be measured only by a future staged preparation"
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
    "reuse_existing_published_data": true,
    "mode_scope": "required source-data mode; to be measured only by a future staged preparation"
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
    "reuse_existing_published_data": true,
    "mode_scope": "required source-data mode; to be measured only by a future staged preparation"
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
    "reuse_existing_published_data": true,
    "mode_scope": "required source-data mode; to be measured only by a future staged preparation"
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
    "reuse_existing_published_data": true,
    "mode_scope": "required source-data mode; to be measured only by a future staged preparation"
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
    "reuse_existing_published_data": true,
    "mode_scope": "required source-data mode; to be measured only by a future staged preparation"
  },
  {
    "path": "tests/linux_reference/lcm_locked/lib/math/lcm.c",
    "origin_path": "lib/math/lcm.c",
    "repository": "torvalds/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "source_url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/lib/math/lcm.c",
    "bytes": 482,
    "sha256": "28e70a2845b53d2c693da9154b23cf7db3fde34de4d6fb743e45c1746aed178c",
    "git_blob": "6e0b2e7367007db3a7a1edaa148f2b08bedcc1c6",
    "mode": 420,
    "mode_scope": "required source-data mode; to be measured only by a future staged preparation",
    "reuse_existing_published_data": false
  },
  {
    "path": "tests/linux_reference/lcm_locked/include/linux/lcm.h",
    "origin_path": "include/linux/lcm.h",
    "repository": "torvalds/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "source_url": "https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/lcm.h",
    "bytes": 275,
    "sha256": "28fdc924017ba93184cac351ee25440ea56768d01c8c1982a57b233dbd3e24e2",
    "git_blob": "0db3efd56efbbe478dff8d81b18ce655fb3a250a",
    "mode": 420,
    "mode_scope": "required source-data mode; to be measured only by a future staged preparation",
    "reuse_existing_published_data": false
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
    "path": "tests/fixtures/linux_lcm_v1/gcd-parent.hepta.txt",
    "repository": "TrillionniumFoundation/HeptaKernel",
    "origin_blob": "1465ccff65b6e0e693c842ff2bfba6840c973b9e",
    "purpose": "fixed complete GCD HIA; data only, renamed complete helper bodies",
    "bytes": 6487,
    "sha256": "0cc3571a4d6618efb7d39ee5e3bbaa39db27717b18a4a69040c22fab0974a442",
    "git_blob": "1465ccff65b6e0e693c842ff2bfba6840c973b9e",
    "mode": 420,
    "mode_scope": "required source-data mode; to be measured only by a future staged preparation",
    "reuse_existing_published_data": false
  },
  {
    "path": "tests/fixtures/linux_lcm_v1/divider-parent.hepta.txt",
    "repository": "TrillionniumFoundation/HeptaKernel",
    "origin_blob": "768d887f966b3dae1214a7a60f8858dee6251fa5",
    "purpose": "published complete ktime-delta HIA; data only, parameterized complete divider body",
    "bytes": 5776,
    "sha256": "0d1cb950649d913f66f0aecfdb9a20c143842ea7ae7010e42ab4f8c25fc8ce2e",
    "git_blob": "768d887f966b3dae1214a7a60f8858dee6251fa5",
    "mode": 420,
    "mode_scope": "required source-data mode; to be measured only by a future staged preparation",
    "reuse_existing_published_data": false
  },
  {
    "path": "tests/fixtures/linux_lcm_v1/typed-parent.py.txt",
    "repository": "TrillionniumFoundation/HeptaKernel",
    "origin_blob": "c8204f198621ed2c92356ee8cec2d2de204edd76",
    "purpose": "complete bounded GCD typed interpreter parent; data only",
    "bytes": 15075,
    "sha256": "cc3fcc925575018b3050d97be4a972217a752ddadf7a1745f87539692219bb43",
    "git_blob": "c8204f198621ed2c92356ee8cec2d2de204edd76",
    "mode": 420,
    "mode_scope": "required source-data mode; to be measured only by a future staged preparation",
    "reuse_existing_published_data": false
  },
  {
    "path": "tests/fixtures/linux_lcm_v1/typed-whole-inverse.json",
    "repository": "TrillionniumFoundation/HeptaKernel",
    "origin_blob": "30d48de33f47438641a3bc8b2d092c44bbe930f0",
    "purpose": "full typed interpreter sixteen-edit parent recovery",
    "bytes": 11534,
    "sha256": "82ce44103089add28a1b3c870ecf34ac561f4c27378309afc4b92a211405827a",
    "git_blob": "30d48de33f47438641a3bc8b2d092c44bbe930f0",
    "mode": 420,
    "mode_scope": "required source-data mode; to be measured only by a future staged preparation",
    "reuse_existing_published_data": false
  },
  {
    "path": "tests/fixtures/linux_lcm_v1/literals.py.txt",
    "repository": "TrillionniumFoundation/HeptaKernel",
    "origin_blob": "bd01586216f34e345b2a106ef4a4710f8a42c2f4",
    "purpose": "128 independent literal integer facts; data only",
    "bytes": 10700,
    "sha256": "6c850123b7a6654df5457ef4ff609910b774c0ff6d3a51af369da5241199a7e9",
    "git_blob": "bd01586216f34e345b2a106ef4a4710f8a42c2f4",
    "mode": 420,
    "mode_scope": "required source-data mode; to be measured only by a future staged preparation",
    "reuse_existing_published_data": false
  },
  {
    "path": "tests/fixtures/linux_lcm_v1/author-parent.py.txt",
    "repository": "TrillionniumFoundation/HeptaKernel",
    "origin_blob": "73a0994360a688006b95a65d93b6967d2c4df59b",
    "purpose": "complete GCD author parent; data only",
    "bytes": 36719,
    "sha256": "0a727639fb8fd515884f75b4518e9c893a4df8d33a68918b5fff42149050b84e",
    "git_blob": "73a0994360a688006b95a65d93b6967d2c4df59b",
    "mode": 420,
    "mode_scope": "required source-data mode; to be measured only by a future staged preparation",
    "reuse_existing_published_data": false
  },
  {
    "path": "tests/fixtures/linux_lcm_v1/cases-parent.py.txt",
    "repository": "TrillionniumFoundation/HeptaKernel",
    "origin_blob": "74bd479693b73b3e50360066f768e0a895f935ad",
    "purpose": "complete GCD pair corpus parent; data only",
    "bytes": 4017,
    "sha256": "915a8397e67573370fe4cb23940c787eadbed34a5649b7c8934d8fdf7bdc4a23",
    "git_blob": "74bd479693b73b3e50360066f768e0a895f935ad",
    "mode": 420,
    "mode_scope": "required source-data mode; to be measured only by a future staged preparation",
    "reuse_existing_published_data": false
  },
  {
    "path": "tests/fixtures/linux_lcm_v1/cases-whole-inverse.json",
    "repository": "TrillionniumFoundation/HeptaKernel",
    "origin_blob": "91f397ca115156879ecf2daf0ff7d42a7b9aa39c",
    "purpose": "complete four-edit corpus parent recovery",
    "bytes": 1804,
    "sha256": "bd8981e278489e54e69be1ef7eba2495328c7e3b869ef5708a84fc7e753d1c95",
    "git_blob": "91f397ca115156879ecf2daf0ff7d42a7b9aa39c",
    "mode": 420,
    "mode_scope": "required source-data mode; to be measured only by a future staged preparation",
    "reuse_existing_published_data": false
  },
  {
    "path": "tests/fixtures/linux_lcm_v1/hia-whole-inverse.json",
    "repository": "TrillionniumFoundation/HeptaKernel",
    "origin_blob": "cfaa5171084d5ba7a24761452027a96c86643c59",
    "purpose": "complete HIA five-edit parent recovery plus three full helper definitions",
    "bytes": 26106,
    "sha256": "8263fc4ed6b88541d23b4d2735e0cf2a7484e6c4d18421861c39cc54a017f22c",
    "git_blob": "cfaa5171084d5ba7a24761452027a96c86643c59",
    "mode": 420,
    "mode_scope": "required source-data mode; to be measured only by a future staged preparation",
    "reuse_existing_published_data": false
  }
]''')
WIDTHS = (32, 64, 32, 64)
EXPORTS = ("native_linux_lcm32_v1", "native_linux_lcm64_v1", "native_linux_lcm_not_zero32_v1", "native_linux_lcm_not_zero64_v1")
LINUX_NAMES = ("lcm", "lcm", "lcm_not_zero", "lcm_not_zero")
NEW_INPUTS = (
    SOURCE_REL, ABI_REL, LOCK_REL, "tools/author_linux_lcm_v1.py",
    "tests/linux_lcm_v1_reference.py", "tests/linux_lcm_v1_cases.py",
    "tests/linux_lcm_v1_text.py", "tests/test_linux_lcm_v1.py",
    "docs/native-linux-lcm-v1.md",
)
EXPECTED_DEFINITIONS = json.loads(r'''{
  "gcd": {
    "path": "tests/linux_reference/lcm_locked/lib/math/gcd.c",
    "signature": "unsigned long gcd(unsigned long a, unsigned long b)",
    "text": "unsigned long gcd(unsigned long a, unsigned long b)\n{\n\tunsigned long r = a | b;\n\n\tif (!a || !b)\n\t\treturn r;\n\n#if !defined(CONFIG_CPU_NO_EFFICIENT_FFS)\n\tif (static_branch_likely(&efficient_ffs_key))\n\t\treturn binary_gcd(a, b);\n#endif\n\n\t/* Isolate lsbit of r */\n\tr &= -r;\n\n\twhile (!(b & r))\n\t\tb >>= 1;\n\tif (b == r)\n\t\treturn r;\n\n\tfor (;;) {\n\t\twhile (!(a & r))\n\t\t\ta >>= 1;\n\t\tif (a == r)\n\t\t\treturn r;\n\t\tif (a == b)\n\t\t\treturn a;\n\n\t\tif (a < b)\n\t\t\tswap(a, b);\n\t\ta -= b;\n\t\ta >>= 1;\n\t\tif (a & r)\n\t\t\ta += b;\n\t\ta >>= 1;\n\t}\n}"
  },
  "binary_gcd": {
    "path": "tests/linux_reference/lcm_locked/lib/math/gcd.c",
    "signature": "static unsigned long binary_gcd(unsigned long a, unsigned long b)",
    "text": "static unsigned long binary_gcd(unsigned long a, unsigned long b)\n{\n\tunsigned long r = a | b;\n\n\tb >>= __ffs(b);\n\tif (b == 1)\n\t\treturn r & -r;\n\n\tfor (;;) {\n\t\ta >>= __ffs(a);\n\t\tif (a == 1)\n\t\t\treturn r & -r;\n\t\tif (a == b)\n\t\t\treturn a << __ffs(r);\n\n\t\tif (a < b)\n\t\t\tswap(a, b);\n\t\ta -= b;\n\t}\n}"
  },
  "lcm": {
    "path": "tests/linux_reference/lcm_locked/lib/math/lcm.c",
    "signature": "unsigned long lcm(unsigned long a, unsigned long b)",
    "text": "unsigned long lcm(unsigned long a, unsigned long b)\n{\n\tif (a && b)\n\t\treturn (a / gcd(a, b)) * b;\n\telse\n\t\treturn 0;\n}"
  },
  "lcm_not_zero": {
    "path": "tests/linux_reference/lcm_locked/lib/math/lcm.c",
    "signature": "unsigned long lcm_not_zero(unsigned long a, unsigned long b)",
    "text": "unsigned long lcm_not_zero(unsigned long a, unsigned long b)\n{\n\tunsigned long l = lcm(a, b);\n\n\tif (l)\n\t\treturn l;\n\n\treturn (b ? : a);\n}"
  }
}''')
DECLARATION_CONTEXT = json.loads(r'''"DECLARE_STATIC_KEY_TRUE(efficient_ffs_key);\n\nunsigned long gcd(unsigned long a, unsigned long b) __attribute_const__;\n"''')
LCM_DECLARATION_CONTEXT = json.loads(r'''"unsigned long lcm(unsigned long a, unsigned long b) __attribute_const__;\nunsigned long lcm_not_zero(unsigned long a, unsigned long b) __attribute_const__;"''')
HIA_SOURCE = r'''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_lcm32_v1,native_linux_lcm64_v1,native_linux_lcm_not_zero32_v1,native_linux_lcm_not_zero64_v1)
fn native_linux_lcm32_v1(left:u64,right:u64) -> (u64) effects(trap) entry(start)
block start(left:u64,right:u64)
  word_mask:u64 = const() {"value":4294967295}
  normalized_left:u64 = bit.and(left,word_mask)
  normalized_right:u64 = bit.and(right,word_mask)
  initial_zero:u64 = const() {"value":0}
  left_is_zero:bool = compare.eq(normalized_left,initial_zero)
  branch left_is_zero done(initial_zero) nonzero_left(normalized_left,normalized_right)
block nonzero_left(nz_left:u64,nz_right:u64)
  second_zero:u64 = const() {"value":0}
  right_is_zero:bool = compare.eq(nz_right,second_zero)
  branch right_is_zero done(second_zero) compute(nz_left,nz_right)
block compute(co_left:u64,co_right:u64)
  common_divisor:u64 = call(co_left,co_right) {"function":"lcm_gcd32_v1"}
  exact_quotient:u64 = call(co_left,common_divisor) {"function":"lcm_div_u64_v1"}
  wrapped_product:u64 = int.mul.wrap(exact_quotient,co_right)
  output_mask:u64 = const() {"value":4294967295}
  selected_product:u64 = bit.and(wrapped_product,output_mask)
  ret(selected_product)
block done(done_value:u64)
  ret(done_value)
end
fn native_linux_lcm64_v1(left:u64,right:u64) -> (u64) effects(trap) entry(start)
block start(left:u64,right:u64)
  word_mask:u64 = const() {"value":18446744073709551615}
  normalized_left:u64 = bit.and(left,word_mask)
  normalized_right:u64 = bit.and(right,word_mask)
  initial_zero:u64 = const() {"value":0}
  left_is_zero:bool = compare.eq(normalized_left,initial_zero)
  branch left_is_zero done(initial_zero) nonzero_left(normalized_left,normalized_right)
block nonzero_left(nz_left:u64,nz_right:u64)
  second_zero:u64 = const() {"value":0}
  right_is_zero:bool = compare.eq(nz_right,second_zero)
  branch right_is_zero done(second_zero) compute(nz_left,nz_right)
block compute(co_left:u64,co_right:u64)
  common_divisor:u64 = call(co_left,co_right) {"function":"lcm_gcd64_v1"}
  exact_quotient:u64 = call(co_left,common_divisor) {"function":"lcm_div_u64_v1"}
  wrapped_product:u64 = int.mul.wrap(exact_quotient,co_right)
  output_mask:u64 = const() {"value":18446744073709551615}
  selected_product:u64 = bit.and(wrapped_product,output_mask)
  ret(selected_product)
block done(done_value:u64)
  ret(done_value)
end
fn native_linux_lcm_not_zero32_v1(left:u64,right:u64) -> (u64) effects(trap) entry(start)
block start(left:u64,right:u64)
  word_mask:u64 = const() {"value":4294967295}
  normalized_left:u64 = bit.and(left,word_mask)
  normalized_right:u64 = bit.and(right,word_mask)
  lcm_value:u64 = call(normalized_left,normalized_right) {"function":"native_linux_lcm32_v1"}
  initial_zero:u64 = const() {"value":0}
  lcm_is_nonzero:bool = compare.gt(lcm_value,initial_zero)
  branch lcm_is_nonzero done(lcm_value) fallback(normalized_left,normalized_right)
block fallback(fallback_left:u64,fallback_right:u64)
  fallback_zero:u64 = const() {"value":0}
  right_is_nonzero:bool = compare.gt(fallback_right,fallback_zero)
  branch right_is_nonzero done(fallback_right) done(fallback_left)
block done(done_value:u64)
  ret(done_value)
end
fn native_linux_lcm_not_zero64_v1(left:u64,right:u64) -> (u64) effects(trap) entry(start)
block start(left:u64,right:u64)
  word_mask:u64 = const() {"value":18446744073709551615}
  normalized_left:u64 = bit.and(left,word_mask)
  normalized_right:u64 = bit.and(right,word_mask)
  lcm_value:u64 = call(normalized_left,normalized_right) {"function":"native_linux_lcm64_v1"}
  initial_zero:u64 = const() {"value":0}
  lcm_is_nonzero:bool = compare.gt(lcm_value,initial_zero)
  branch lcm_is_nonzero done(lcm_value) fallback(normalized_left,normalized_right)
block fallback(fallback_left:u64,fallback_right:u64)
  fallback_zero:u64 = const() {"value":0}
  right_is_nonzero:bool = compare.gt(fallback_right,fallback_zero)
  branch right_is_nonzero done(fallback_right) done(fallback_left)
block done(done_value:u64)
  ret(done_value)
end
fn lcm_gcd32_v1(left:u64,right:u64) -> (u64) effects(trap) entry(start)
block start(left:u64,right:u64)
  word_mask:u64 = const() {"value":4294967295}
  normalized_left:u64 = bit.and(left,word_mask)
  normalized_right:u64 = bit.and(right,word_mask)
  either_bits:u64 = bit.or(normalized_left,normalized_right)
  initial_zero:u64 = const() {"value":0}
  left_is_zero:bool = compare.eq(normalized_left,initial_zero)
  branch left_is_zero done(either_bits) nonzero_left(normalized_left,normalized_right,either_bits)
block nonzero_left(nz_a:u64,nz_b:u64,nz_bits:u64)
  second_zero:u64 = const() {"value":0}
  right_is_zero:bool = compare.eq(nz_b,second_zero)
  branch right_is_zero done(nz_bits) isolate(nz_a,nz_b,nz_bits)
block isolate(iso_a:u64,iso_b:u64,iso_bits:u64)
  isolate_zero:u64 = const() {"value":0}
  negative_bits:u64 = int.sub.wrap(isolate_zero,iso_bits)
  lowest_bit:u64 = bit.and(iso_bits,negative_bits)
  jump b_loop(iso_a,iso_b,lowest_bit)
block b_loop(bl_a:u64,bl_b:u64,bl_r:u64)
  right_bit:u64 = bit.and(bl_b,bl_r)
  right_zero:u64 = const() {"value":0}
  right_even:bool = compare.eq(right_bit,right_zero)
  branch right_even b_shift(bl_a,bl_b,bl_r) b_ready(bl_a,bl_b,bl_r)
block b_shift(bs_a:u64,bs_b:u64,bs_r:u64)
  right_one:u64 = const() {"value":1}
  shifted_right:u64 = int.shr.checked(bs_b,right_one)
  jump b_loop(bs_a,shifted_right,bs_r)
block b_ready(br_a:u64,br_b:u64,br_r:u64)
  right_is_lowest:bool = compare.eq(br_b,br_r)
  branch right_is_lowest done(br_r) a_loop(br_a,br_b,br_r)
block a_loop(al_a:u64,al_b:u64,al_r:u64)
  left_bit:u64 = bit.and(al_a,al_r)
  left_zero:u64 = const() {"value":0}
  left_even:bool = compare.eq(left_bit,left_zero)
  branch left_even a_shift(al_a,al_b,al_r) a_ready(al_a,al_b,al_r)
block a_shift(as_a:u64,as_b:u64,as_r:u64)
  left_one:u64 = const() {"value":1}
  shifted_left:u64 = int.shr.checked(as_a,left_one)
  jump a_loop(shifted_left,as_b,as_r)
block a_ready(ar_a:u64,ar_b:u64,ar_r:u64)
  left_is_lowest:bool = compare.eq(ar_a,ar_r)
  branch left_is_lowest done(ar_r) equal(ar_a,ar_b,ar_r)
block equal(eq_a:u64,eq_b:u64,eq_r:u64)
  equal_words:bool = compare.eq(eq_a,eq_b)
  branch equal_words done(eq_a) order(eq_a,eq_b,eq_r)
block order(or_a:u64,or_b:u64,or_r:u64)
  right_is_larger:bool = compare.gt(or_b,or_a)
  branch right_is_larger subtract(or_b,or_a,or_r) subtract(or_a,or_b,or_r)
block subtract(sub_large:u64,sub_small:u64,sub_r:u64)
  difference:u64 = int.sub.wrap(sub_large,sub_small)
  first_one:u64 = const() {"value":1}
  first_half:u64 = int.shr.checked(difference,first_one)
  correction_bit:u64 = bit.and(first_half,sub_r)
  correction_zero:u64 = const() {"value":0}
  correction_needed:bool = compare.gt(correction_bit,correction_zero)
  branch correction_needed correct(first_half,sub_small,sub_r) finish(first_half,sub_small,sub_r)
block correct(co_half:u64,co_b:u64,co_r:u64)
  corrected_half:u64 = int.add.wrap(co_half,co_b)
  jump finish(corrected_half,co_b,co_r)
block finish(fi_half:u64,fi_b:u64,fi_r:u64)
  final_one:u64 = const() {"value":1}
  next_left:u64 = int.shr.checked(fi_half,final_one)
  jump a_loop(next_left,fi_b,fi_r)
block done(done_value:u64)
  ret(done_value)
end
fn lcm_gcd64_v1(left:u64,right:u64) -> (u64) effects(trap) entry(start)
block start(left:u64,right:u64)
  word_mask:u64 = const() {"value":18446744073709551615}
  normalized_left:u64 = bit.and(left,word_mask)
  normalized_right:u64 = bit.and(right,word_mask)
  either_bits:u64 = bit.or(normalized_left,normalized_right)
  initial_zero:u64 = const() {"value":0}
  left_is_zero:bool = compare.eq(normalized_left,initial_zero)
  branch left_is_zero done(either_bits) nonzero_left(normalized_left,normalized_right,either_bits)
block nonzero_left(nz_a:u64,nz_b:u64,nz_bits:u64)
  second_zero:u64 = const() {"value":0}
  right_is_zero:bool = compare.eq(nz_b,second_zero)
  branch right_is_zero done(nz_bits) isolate(nz_a,nz_b,nz_bits)
block isolate(iso_a:u64,iso_b:u64,iso_bits:u64)
  isolate_zero:u64 = const() {"value":0}
  negative_bits:u64 = int.sub.wrap(isolate_zero,iso_bits)
  lowest_bit:u64 = bit.and(iso_bits,negative_bits)
  jump b_loop(iso_a,iso_b,lowest_bit)
block b_loop(bl_a:u64,bl_b:u64,bl_r:u64)
  right_bit:u64 = bit.and(bl_b,bl_r)
  right_zero:u64 = const() {"value":0}
  right_even:bool = compare.eq(right_bit,right_zero)
  branch right_even b_shift(bl_a,bl_b,bl_r) b_ready(bl_a,bl_b,bl_r)
block b_shift(bs_a:u64,bs_b:u64,bs_r:u64)
  right_one:u64 = const() {"value":1}
  shifted_right:u64 = int.shr.checked(bs_b,right_one)
  jump b_loop(bs_a,shifted_right,bs_r)
block b_ready(br_a:u64,br_b:u64,br_r:u64)
  right_is_lowest:bool = compare.eq(br_b,br_r)
  branch right_is_lowest done(br_r) a_loop(br_a,br_b,br_r)
block a_loop(al_a:u64,al_b:u64,al_r:u64)
  left_bit:u64 = bit.and(al_a,al_r)
  left_zero:u64 = const() {"value":0}
  left_even:bool = compare.eq(left_bit,left_zero)
  branch left_even a_shift(al_a,al_b,al_r) a_ready(al_a,al_b,al_r)
block a_shift(as_a:u64,as_b:u64,as_r:u64)
  left_one:u64 = const() {"value":1}
  shifted_left:u64 = int.shr.checked(as_a,left_one)
  jump a_loop(shifted_left,as_b,as_r)
block a_ready(ar_a:u64,ar_b:u64,ar_r:u64)
  left_is_lowest:bool = compare.eq(ar_a,ar_r)
  branch left_is_lowest done(ar_r) equal(ar_a,ar_b,ar_r)
block equal(eq_a:u64,eq_b:u64,eq_r:u64)
  equal_words:bool = compare.eq(eq_a,eq_b)
  branch equal_words done(eq_a) order(eq_a,eq_b,eq_r)
block order(or_a:u64,or_b:u64,or_r:u64)
  right_is_larger:bool = compare.gt(or_b,or_a)
  branch right_is_larger subtract(or_b,or_a,or_r) subtract(or_a,or_b,or_r)
block subtract(sub_large:u64,sub_small:u64,sub_r:u64)
  difference:u64 = int.sub.wrap(sub_large,sub_small)
  first_one:u64 = const() {"value":1}
  first_half:u64 = int.shr.checked(difference,first_one)
  correction_bit:u64 = bit.and(first_half,sub_r)
  correction_zero:u64 = const() {"value":0}
  correction_needed:bool = compare.gt(correction_bit,correction_zero)
  branch correction_needed correct(first_half,sub_small,sub_r) finish(first_half,sub_small,sub_r)
block correct(co_half:u64,co_b:u64,co_r:u64)
  corrected_half:u64 = int.add.wrap(co_half,co_b)
  jump finish(corrected_half,co_b,co_r)
block finish(fi_half:u64,fi_b:u64,fi_r:u64)
  final_one:u64 = const() {"value":1}
  next_left:u64 = int.shr.checked(fi_half,final_one)
  jump a_loop(next_left,fi_b,fi_r)
block done(done_value:u64)
  ret(done_value)
end
fn lcm_div_u64_v1(value:u64,divisor:u64) -> (u64) effects(trap) entry(start)
block start(value:u64,divisor:u64)
  bit_count:u64 = const() {"value":64}
  initial_quotient:u64 = const() {"value":0}
  initial_remainder:u64 = const() {"value":0}
  jump loop(value,bit_count,initial_quotient,initial_remainder,divisor)
block loop(loop_value:u64,loop_index:u64,loop_quotient:u64,loop_remainder:u64,loop_divisor:u64)
  zero:u64 = const() {"value":0}
  more:bool = compare.gt(loop_index,zero)
  branch more next_bit(loop_value,loop_index,loop_quotient,loop_remainder,loop_divisor) done(loop_quotient)
block next_bit(bit_value:u64,bit_index:u64,bit_quotient:u64,bit_remainder:u64,bit_divisor:u64)
  one:u64 = const() {"value":1}
  two:u64 = const() {"value":2}
  next_index:u64 = int.sub.wrap(bit_index,one)
  shifted_value:u64 = int.shr.checked(bit_value,next_index)
  digit:u64 = bit.and(shifted_value,one)
  doubled_remainder:u64 = int.mul.wrap(bit_remainder,two)
  remainder_candidate:u64 = int.add.wrap(doubled_remainder,digit)
  doubled_quotient:u64 = int.mul.wrap(bit_quotient,two)
  takes_one:bool = compare.ge(remainder_candidate,bit_divisor)
  branch takes_one subtract(bit_value,next_index,doubled_quotient,remainder_candidate,bit_divisor) keep(bit_value,next_index,doubled_quotient,remainder_candidate,bit_divisor)
block subtract(subtract_value:u64,subtract_index:u64,subtract_quotient:u64,subtract_remainder:u64,subtract_divisor:u64)
  subtract_one:u64 = const() {"value":1}
  advanced_quotient:u64 = int.add.wrap(subtract_quotient,subtract_one)
  reduced_remainder:u64 = int.sub.wrap(subtract_remainder,subtract_divisor)
  jump loop(subtract_value,subtract_index,advanced_quotient,reduced_remainder,subtract_divisor)
block keep(keep_value:u64,keep_index:u64,keep_quotient:u64,keep_remainder:u64,keep_divisor:u64)
  jump loop(keep_value,keep_index,keep_quotient,keep_remainder,keep_divisor)
block done(done_quotient:u64)
  ret(done_quotient)
end
'''

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def json_bytes(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()

def source_paths():
    paths = [row["path"] for row in PINS] + list(NEW_INPUTS)
    assert len(paths) == len(set(paths)) == 42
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
    if inputs[LCM_DECLARATION_HEADER].decode("ascii").count(LCM_DECLARATION_CONTEXT) != 1:
        raise ValueError("both fixed LCM unsigned-long declarations")
    header = inputs[HEADER].decode("ascii")
    declaration = inputs[DECLARATION_HEADER].decode("ascii")
    if header.count("#if !defined(CONFIG_CPU_NO_EFFICIENT_FFS)") != 2:
        raise ValueError("exact fast-helper and dispatch conditionals")
    if declaration.count(DECLARATION_CONTEXT) != 1:
        raise ValueError("exact unsigned-long declaration and static-key context")
    if "DEFINE_STATIC_KEY_TRUE(efficient_ffs_key);" not in header:
        raise ValueError("preserved Linux static key; never executed by this leaf")
    if "if (static_branch_likely(&efficient_ffs_key))\n\t\treturn binary_gcd(a, b);" not in header:
        raise ValueError("preserved fast dispatch; HIA selects only equivalent fallback values")
    types = inputs["tests/linux_reference/hweight_locked/include/uapi/asm-generic/int-ll64.h"].decode("ascii")
    for item in ("typedef unsigned int __u32;", "typedef unsigned long long __u64;"):
        if item not in types:
            raise ValueError("fixed unsigned32/64 types")
    word = inputs["tests/linux_reference/hweight_locked/include/asm-generic/bitsperlong.h"].decode("ascii")
    if "#ifdef CONFIG_64BIT\n#define BITS_PER_LONG 64\n#else\n#define BITS_PER_LONG 32" not in word:
        raise ValueError("both fixed unsigned-long widths")
    abi_word = inputs["tests/linux_reference/hweight_locked/arch/x86/include/uapi/asm/bitsperlong.h"].decode("ascii")
    if "#if defined(__x86_64__) && !defined(__ILP32__)" not in abi_word:
        raise ValueError("fixed x86 unsigned-long ABI distinction")
    kernel = inputs["tests/linux_reference/lcm_locked/include/linux/kernel.h"].decode("ascii")
    for item in ("#include <linux/types.h>", "#include <linux/bitops.h>", "#include <linux/minmax.h>"):
        if item not in kernel:
            raise ValueError("fixed gcd source include context")
    minimum = inputs["tests/linux_reference/lcm_locked/include/linux/minmax.h"].decode("ascii")
    if "#define swap(a, b)" not in minimum:
        raise ValueError("whole unsigned-word swap context")
    jump = inputs["tests/linux_reference/lcm_locked/include/linux/jump_label.h"].decode("ascii")
    for item in ("#define DEFINE_STATIC_KEY_TRUE(name)", "#define DECLARE_STATIC_KEY_TRUE(name)",
                 "#define static_branch_likely(x)"):
        if item not in jump:
            raise ValueError("static key declarations are pinned data only")
    ffs = inputs["tests/linux_reference/lcm_locked/include/asm-generic/bitops/__ffs.h"].decode("ascii")
    if "Undefined if no bit exists" not in ffs or "#if BITS_PER_LONG == 64" not in ffs:
        raise ValueError("zero exclusion and unsigned-long bit-scan context")
    compiler = inputs[COMPILER_FIXTURES + "generate_hia_selfhost.py.txt"].decode("ascii")
    if '"u64": 1' not in compiler:
        raise ValueError("existing scalar code")
    for op in ("int.add.wrap", "int.sub.wrap", "int.mul.wrap", "bit.and", "bit.or",
               "int.shr.checked", "compare.eq", "compare.gt", "compare.ge", "call"):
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
        "schema": "heptakernel.linux-lcm-v1-source-lock.v1",
        "repository": "torvalds/linux", "commit": LINUX_COMMIT,
        "profiles": {"32": "LCM functions with32-bit unsigned long; both raw words reduce to low32",
                     "64": "LCM functions with64-bit unsigned long; both raw words remain full64"},
        "source_semantics": "lcm guards zero operands, divides a by gcd(a,b), then multiplies b in unsigned-long width. lcm_not_zero tests the wrapped lcm result before the exact b?:a fallback. Complete gcd/binary_gcd definitions are retained; no static key is executed.",
        "scope": "Four complete Linux definitions, declarations and20 selected integer, bit-scan, swap and static-key context files; not a recursive C, assembly, configuration or kernel build closure.",
        "files": [{**row, "local_path": row["path"]} for row in PINS if row["repository"] == "torvalds/linux"],
        "definitions": {name: {"text": body, **identity(body.encode("ascii"))}
                        for name, body in definitions.items()},
        "declaration_context": {"text": DECLARATION_CONTEXT,
                                **identity(DECLARATION_CONTEXT.encode("ascii"))},
        "lcm_declaration_context": {"text": LCM_DECLARATION_CONTEXT,
                                    **identity(LCM_DECLARATION_CONTEXT.encode("ascii"))},
        "zero_convention": "lcm returns0 when either normalized operand is0. lcm_not_zero returns b if b is nonzero, otherwise a, when the computed lcm is0.",
        "numeric_profile_is_machine_abi": False,
    }

def make_abi():
    source = render()
    exports = []
    for width, name, linux_name in zip(WIDTHS, EXPORTS, LINUX_NAMES):
        exports.append({"name": name, "linux_name": linux_name,
                        "linux_bindings": [linux_name + " when unsigned long is" + str(width) + " bits"],
                        "parameters": ["left:u64", "right:u64"], "parameter_codes": [1, 1],
                        "scalar_register_words": 2, "result": "u64", "result_code": 1,
                        "effects": ["trap"], "effect_mask": 8, "metadata_contract": 1,
                        "selected_bits": width, "result_range": [0, (1 << width) - 1]})
    return {
        "schema": "heptakernel.native-linux-lcm-v1-abi.v1", "source": SOURCE_REL,
        "source_identity": identity(source), "profile": PROFILE, "metadata_contract": 1,
        "linux_reference": {"commit": LINUX_COMMIT, "lock": LOCK_REL},
        "linux_source_lock": LOCK_REL, "export_count": 4, "exports": exports,
        "import_count": 0, "imports": [], "buffers": 0, "state": 0,
        "record_count_expected": 4, "metadata_bytes_expected": 32 + 320 * 4,
        "relocations_expected": 0,
        "input_domain": "Two exact raw u64 words. Profile32 normalizes both low32 before zero checks; profile64 preserves both entire words.",
        "output_encoding": "Unsigned selected-word LCM data; final multiplication wraps modulo2^32 or2^64. A high bit is not errno, bool or signed narrowing.",
        "arithmetic": "Public LCM uses a/gcd(a,b) before multiplying b. The independent oracle forms an unbounded product before exact division. lcm_not_zero preserves the source result test and b?:a fallback. Positive inputs have nonzero modular LCM because its2-adic order is max(v2(a),v2(b))<word_width.",
        "effect_contract": "Existing checked right shifts require unchanged trap effect8. GCD shift amounts are1; divider indices are63 through0. All public raw-word pairs return; no memory, clock, static-key or system state is accessed.",
        "private_division_contract": "The internal64-round divider is reached only with positive gcd divisor. Prefix invariant after k bits: prefix=q*d+r,0<=r<d and r<2^k. Before each of64 shifts k<64, hence doubled remainder plus digit fitsu64 even for full64 divisors.",
        "internal_calls": 6, "maximum_call_depth": 3,
        "instruction_bound": {"gcd_upper": "44*W-15", "divider_exact": "904+3*popcount(quotient)",
                              "divider_maximum": 1096, "public_upper": "44*W+1104",
                              "maximum32": 2512, "maximum64": 3920,
                              "interpreter_fuel_limit": 4096},
        "block_bound": {"gcd_upper": "14*W-5", "divider_exact": 195,
                        "maximum32": 643, "maximum64": 1091,
                        "interpreter_block_limit": 2048},
        "source_counts": {"functions": len(re.findall(rb"(?m)^fn ", source)),
                          "blocks": len(re.findall(rb"(?m)^block ", source)),
                          "instructions": sum(line.startswith(b"  ") for line in source.splitlines())},
        "source_only_profiles": "Both widths use the same future u64 machine carrier. Profile32 models C unsigned-long conversion and arithmetic; it is not an executed32-bit native ABI.",
        "default_runtime_integrated": False, "full_linux_acceptance": "HOLD",
        "qualification": {"stage": "source_only_candidate", "new_hia_compilations": 0,
                          "new_library_loads": 0, "new_native_calls": 0, "new_guest_boots": 0},
    }

def check(root=ROOT):
    inputs = read_pins(root)
    linux_definitions(inputs)
    lock = json.loads(inputs[PROFILE_LOCK])
    if lock["profile"] != PROFILE or lock["metadata_contract"] != 1 or lock["public_exports"] < 4:
        raise ValueError("unchanged profile capacity")
    abi = make_abi()
    if abi["source_counts"] != {"functions": 7, "blocks": 50, "instructions": 175}:
        raise ValueError("complete unsigned-word LCM source count")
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
