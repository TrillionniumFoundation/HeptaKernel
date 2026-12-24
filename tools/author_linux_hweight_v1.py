"""Author four supplied-word Linux software hweight helpers from fixed sources."""
from __future__ import annotations
import argparse
import hashlib
import json
import re
import stat
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE_REL = "src/linux_hweight_v1.hepta"
ABI_REL = "compatibility/native-linux-hweight-v1-abi.json"
LOCK_REL = "compatibility/native-linux-hweight-v1-linux-source-lock.json"
PROFILE = "hepta.hia.program.disjoint.v1"
LINUX_COMMIT = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
HEADER = "tests/linux_reference/hweight_locked/lib/hweight.c"
PROFILE_LOCK = "compatibility/hia-link-disjoint-toolchain-lock.json"
FIXTURES = "tests/fixtures/linux_hweight_v1/"
LITERALS = FIXTURES + "literals.py.txt"
VM_PARENT = FIXTURES + "typed-parent.py.txt"
VM_LINEAGE = FIXTURES + "typed-whole-inverse.json"
PINS = json.loads(r'''[
  {
    "path": "tests/linux_reference/hweight_locked/lib/hweight.c",
    "origin_path": "lib/hweight.c",
    "repository": "gregkh/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "mode": 420,
    "bytes": 1971,
    "sha256": "303e5b1657a56768bd1b640a068d8f028d5a7f35dbc469a2b279bcea6872a445",
    "git_blob": "0dfcafc3fd393dc0f929fdaeb730bdf765b1ad15"
  },
  {
    "path": "tests/linux_reference/hweight_locked/include/asm-generic/bitops/arch_hweight.h",
    "origin_path": "include/asm-generic/bitops/arch_hweight.h",
    "repository": "gregkh/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "mode": 420,
    "bytes": 555,
    "sha256": "409a1e3a13097682ec788a0d708394a9fcdada6ac5fb264ff5c2eb0ec4d13be5",
    "git_blob": "c2705e1d220d1567186ecfc219c075fbe1aa0ba4"
  },
  {
    "path": "tests/linux_reference/hweight_locked/include/asm-generic/bitops/const_hweight.h",
    "origin_path": "include/asm-generic/bitops/const_hweight.h",
    "repository": "gregkh/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "mode": 420,
    "bytes": 1711,
    "sha256": "9bbc94bc89ae521e00be3fea4c2bc1e33fc7b4bf9b8cfd87df2c46236efe84c4",
    "git_blob": "149faeeeeaf2cca1dbc62891c8314bf5ab07e416"
  },
  {
    "path": "tests/linux_reference/hweight_locked/include/asm-generic/bitops/hweight.h",
    "origin_path": "include/asm-generic/bitops/hweight.h",
    "repository": "gregkh/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "mode": 420,
    "bytes": 254,
    "sha256": "68be7f56214439269a08215058fa7d718c5b6a5a4ba3ad3b97589f7e8c397e33",
    "git_blob": "6bf1bba83589686c1e628be659bebbace97a77e3"
  },
  {
    "path": "tests/linux_reference/hweight_locked/include/linux/bitops.h",
    "origin_path": "include/linux/bitops.h",
    "repository": "gregkh/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "mode": 420,
    "bytes": 10494,
    "sha256": "fdee528a2e2a17a568d305dd40cfa6f1bea510e155a0ed32df53bfda47a45209",
    "git_blob": "657eab2725ceff50516fd807458620c5ea5a1b86"
  },
  {
    "path": "tests/linux_reference/hweight_locked/arch/x86/include/asm/bitops.h",
    "origin_path": "arch/x86/include/asm/bitops.h",
    "repository": "gregkh/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "mode": 420,
    "bytes": 11342,
    "sha256": "90f9020b5b66d4d042cee0ed601133d77b27878fb2c839e8fe79fc36e58d7008",
    "git_blob": "c2ce213f2b9bf66960fe9ad9884b312875389db2"
  },
  {
    "path": "tests/linux_reference/hweight_locked/include/linux/types.h",
    "origin_path": "include/linux/types.h",
    "repository": "gregkh/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "mode": 420,
    "bytes": 7039,
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6",
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2"
  },
  {
    "path": "tests/linux_reference/hweight_locked/include/asm-generic/int-ll64.h",
    "origin_path": "include/asm-generic/int-ll64.h",
    "repository": "gregkh/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "mode": 420,
    "bytes": 863,
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a",
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807"
  },
  {
    "path": "tests/linux_reference/hweight_locked/include/uapi/asm-generic/int-ll64.h",
    "origin_path": "include/uapi/asm-generic/int-ll64.h",
    "repository": "gregkh/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "mode": 420,
    "bytes": 879,
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc",
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232"
  },
  {
    "path": "tests/linux_reference/hweight_locked/include/uapi/asm-generic/types.h",
    "origin_path": "include/uapi/asm-generic/types.h",
    "repository": "gregkh/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "mode": 420,
    "bytes": 248,
    "sha256": "e768a8355242ccf2c18e629ff7cebd9cbeda19e7f6823e16f163efa02ce29d35",
    "git_blob": "7ad4dd01b8bf06ea32de159e04ab96bf2396dec0"
  },
  {
    "path": "tests/linux_reference/hweight_locked/arch/x86/include/uapi/asm/bitsperlong.h",
    "origin_path": "arch/x86/include/uapi/asm/bitsperlong.h",
    "repository": "gregkh/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "mode": 420,
    "bytes": 321,
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43",
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6"
  },
  {
    "path": "tests/linux_reference/hweight_locked/include/asm-generic/bitsperlong.h",
    "origin_path": "include/asm-generic/bitsperlong.h",
    "repository": "gregkh/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "mode": 420,
    "bytes": 1466,
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b",
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0"
  },
  {
    "path": "tests/linux_reference/hweight_locked/include/uapi/asm-generic/bitsperlong.h",
    "origin_path": "include/uapi/asm-generic/bitsperlong.h",
    "repository": "gregkh/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "mode": 420,
    "bytes": 1107,
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6",
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11"
  },
  {
    "path": "tests/linux_reference/hweight_locked/include/uapi/linux/types.h",
    "origin_path": "include/uapi/linux/types.h",
    "repository": "gregkh/linux",
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "mode": 420,
    "bytes": 2035,
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd",
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797"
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
    "path": "tests/fixtures/linux_hweight_v1/typed-parent.py.txt",
    "origin_path": "tests/linux_ktime_scalars_v1_text.py",
    "repository": "TrillionniumFoundation/HeptaKernel",
    "commit": "75c17b44fb77f648aaac4f55b44b4f057a26857b",
    "mode": 420,
    "bytes": 5239,
    "sha256": "5a7ebf741a7948dd62191a3097d1780ee8147054b1708353857c7f8b15e299a9",
    "git_blob": "c73c4e69047c6f31a9f0c27fc45bc0bb150a26e2"
  },
  {
    "path": "tests/fixtures/linux_hweight_v1/author-parent.py.txt",
    "origin_path": "tools/author_linux_ktime_scalars_v1.py",
    "repository": "TrillionniumFoundation/HeptaKernel",
    "commit": "75c17b44fb77f648aaac4f55b44b4f057a26857b",
    "mode": 420,
    "bytes": 17035,
    "sha256": "2c538056ac99820649dd4473632556e10d9560856a152988512871a015f93da3",
    "git_blob": "9fcb3eb19f62f503ccc8e1786b38af88001a8d5e"
  },
  {
    "path": "tests/fixtures/linux_hweight_v1/scalar-parent.hepta.txt",
    "origin_path": "src/linux_ktime_scalars_v1.hepta",
    "repository": "TrillionniumFoundation/HeptaKernel",
    "commit": "75c17b44fb77f648aaac4f55b44b4f057a26857b",
    "mode": 420,
    "bytes": 2164,
    "sha256": "575fa928aedcb307fe86925616880757de759aad5b28561bcd8addaa62fe8e21",
    "git_blob": "e7725df0953c87efdb0219b11d1d778c532d70e6"
  },
  {
    "path": "tests/fixtures/linux_hweight_v1/literals.py.txt",
    "origin_path": "tests/fixtures/linux_hweight_v1/literals.py.txt",
    "repository": "TrillionniumFoundation/HeptaKernel",
    "mode": 420,
    "bytes": 7224,
    "sha256": "d4e2ad4488fd43e7a8b2bbd4ca0092aef12d3555adcbe9c6e7913972b6064cc8",
    "git_blob": "ca267fafe1ddff618c1b53ba8a9a2686784dac6e",
    "source_stage": "independent candidate data; immutable Git identity below"
  },
  {
    "path": "tests/fixtures/linux_hweight_v1/typed-whole-inverse.json",
    "origin_path": "tests/fixtures/linux_hweight_v1/typed-whole-inverse.json",
    "repository": "TrillionniumFoundation/HeptaKernel",
    "mode": 420,
    "bytes": 5685,
    "sha256": "fe3d1ed7dad9e4bc1df6d24bdb3f198d15fdc0ae7c644d3239a8add36eaf218a",
    "git_blob": "884be68316a0133a717ad64441c0ede4b852bbf9",
    "source_stage": "independent candidate data; immutable Git identity below"
  }
]''')
WIDTHS = (8, 16, 32, 64)
EXPORTS = tuple("native_linux_hweight" + str(width) + "_v1" for width in WIDTHS)
NEW_INPUTS = (
    SOURCE_REL, ABI_REL, LOCK_REL, "tools/author_linux_hweight_v1.py",
    "tests/linux_hweight_v1_reference.py", "tests/linux_hweight_v1_cases.py",
    "tests/linux_hweight_v1_text.py", "tests/test_linux_hweight_v1.py",
    "docs/native-linux-hweight-v1.md",
)
EXPECTED_FUNCTIONS = json.loads(r'''{
  "__sw_hweight32": "unsignedint__sw_hweight32(unsignedintw){#ifdefCONFIG_ARCH_HAS_FAST_MULTIPLIERw-=(w>>1)&0x55555555;w=(w&0x33333333)+((w>>2)&0x33333333);w=(w+(w>>4))&0x0f0f0f0f;return(w*0x01010101)>>24;#elseunsignedintres=w-((w>>1)&0x55555555);res=(res&0x33333333)+((res>>2)&0x33333333);res=(res+(res>>4))&0x0F0F0F0F;res=res+(res>>8);return(res+(res>>16))&0x000000FF;#endif}",
  "__sw_hweight16": "unsignedint__sw_hweight16(unsignedintw){unsignedintres=w-((w>>1)&0x5555);res=(res&0x3333)+((res>>2)&0x3333);res=(res+(res>>4))&0x0F0F;return(res+(res>>8))&0x00FF;}",
  "__sw_hweight8": "unsignedint__sw_hweight8(unsignedintw){unsignedintres=w-((w>>1)&0x55);res=(res&0x33)+((res>>2)&0x33);return(res+(res>>4))&0x0F;}",
  "__sw_hweight64": "unsignedlong__sw_hweight64(__u64w){#ifBITS_PER_LONG==32return__sw_hweight32((unsignedint)(w>>32))+__sw_hweight32((unsignedint)w);#elifBITS_PER_LONG==64#ifdefCONFIG_ARCH_HAS_FAST_MULTIPLIERw-=(w>>1)&0x5555555555555555ul;w=(w&0x3333333333333333ul)+((w>>2)&0x3333333333333333ul);w=(w+(w>>4))&0x0f0f0f0f0f0f0f0ful;return(w*0x0101010101010101ul)>>56;#else__u64res=w-((w>>1)&0x5555555555555555ul);res=(res&0x3333333333333333ul)+((res>>2)&0x3333333333333333ul);res=(res+(res>>4))&0x0F0F0F0F0F0F0F0Ful;res=res+(res>>8);res=res+(res>>16);return(res+(res>>32))&0x00000000000000FFul;#endif#endif}"
}''')
HIA_SOURCE = r'''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_hweight8_v1,native_linux_hweight16_v1,native_linux_hweight32_v1,native_linux_hweight64_v1)
fn native_linux_hweight8_v1(value:u64) -> (u64) effects(trap) entry(start)
block start(value:u64)
  input_mask:u64 = const() {"value":4294967295}
  word:u64 = bit.and(value,input_mask)
  shift_one:u64 = const() {"value":1}
  pairs_high:u64 = int.shr.checked(word,shift_one)
  pairs_mask:u64 = const() {"value":85}
  pairs_subtrahend:u64 = bit.and(pairs_high,pairs_mask)
  pairs:u64 = int.sub.wrap(word,pairs_subtrahend)
  shift_two:u64 = const() {"value":2}
  quads_high:u64 = int.shr.checked(pairs,shift_two)
  quads_mask:u64 = const() {"value":51}
  quads_low_part:u64 = bit.and(pairs,quads_mask)
  quads_high_part:u64 = bit.and(quads_high,quads_mask)
  quads:u64 = int.add.wrap(quads_low_part,quads_high_part)
  shift_four:u64 = const() {"value":4}
  bytes_high:u64 = int.shr.checked(quads,shift_four)
  bytes_sum:u64 = int.add.wrap(quads,bytes_high)
  result_mask:u64 = const() {"value":15}
  result:u64 = bit.and(bytes_sum,result_mask)
  ret(result)
end
fn native_linux_hweight16_v1(value:u64) -> (u64) effects(trap) entry(start)
block start(value:u64)
  input_mask:u64 = const() {"value":4294967295}
  word:u64 = bit.and(value,input_mask)
  shift_one:u64 = const() {"value":1}
  pairs_high:u64 = int.shr.checked(word,shift_one)
  pairs_mask:u64 = const() {"value":21845}
  pairs_subtrahend:u64 = bit.and(pairs_high,pairs_mask)
  pairs:u64 = int.sub.wrap(word,pairs_subtrahend)
  shift_two:u64 = const() {"value":2}
  quads_high:u64 = int.shr.checked(pairs,shift_two)
  quads_mask:u64 = const() {"value":13107}
  quads_low_part:u64 = bit.and(pairs,quads_mask)
  quads_high_part:u64 = bit.and(quads_high,quads_mask)
  quads:u64 = int.add.wrap(quads_low_part,quads_high_part)
  shift_four:u64 = const() {"value":4}
  bytes_high:u64 = int.shr.checked(quads,shift_four)
  bytes_sum:u64 = int.add.wrap(quads,bytes_high)
  bytes_mask:u64 = const() {"value":3855}
  bytes_count:u64 = bit.and(bytes_sum,bytes_mask)
  shift_eight:u64 = const() {"value":8}
  halfwords_high:u64 = int.shr.checked(bytes_count,shift_eight)
  halfwords:u64 = int.add.wrap(bytes_count,halfwords_high)
  result_mask:u64 = const() {"value":255}
  result:u64 = bit.and(halfwords,result_mask)
  ret(result)
end
fn native_linux_hweight32_v1(value:u64) -> (u64) effects(trap) entry(start)
block start(value:u64)
  input_mask:u64 = const() {"value":4294967295}
  word:u64 = bit.and(value,input_mask)
  shift_one:u64 = const() {"value":1}
  pairs_high:u64 = int.shr.checked(word,shift_one)
  pairs_mask:u64 = const() {"value":1431655765}
  pairs_subtrahend:u64 = bit.and(pairs_high,pairs_mask)
  pairs:u64 = int.sub.wrap(word,pairs_subtrahend)
  shift_two:u64 = const() {"value":2}
  quads_high:u64 = int.shr.checked(pairs,shift_two)
  quads_mask:u64 = const() {"value":858993459}
  quads_low_part:u64 = bit.and(pairs,quads_mask)
  quads_high_part:u64 = bit.and(quads_high,quads_mask)
  quads:u64 = int.add.wrap(quads_low_part,quads_high_part)
  shift_four:u64 = const() {"value":4}
  bytes_high:u64 = int.shr.checked(quads,shift_four)
  bytes_sum:u64 = int.add.wrap(quads,bytes_high)
  bytes_mask:u64 = const() {"value":252645135}
  bytes_count:u64 = bit.and(bytes_sum,bytes_mask)
  shift_eight:u64 = const() {"value":8}
  halfwords_high:u64 = int.shr.checked(bytes_count,shift_eight)
  halfwords:u64 = int.add.wrap(bytes_count,halfwords_high)
  shift_sixteen:u64 = const() {"value":16}
  words_high:u64 = int.shr.checked(halfwords,shift_sixteen)
  words:u64 = int.add.wrap(halfwords,words_high)
  result_mask:u64 = const() {"value":255}
  result:u64 = bit.and(words,result_mask)
  ret(result)
end
fn native_linux_hweight64_v1(value:u64) -> (u64) effects(trap) entry(start)
block start(value:u64)
  input_mask:u64 = const() {"value":18446744073709551615}
  word:u64 = bit.and(value,input_mask)
  shift_one:u64 = const() {"value":1}
  pairs_high:u64 = int.shr.checked(word,shift_one)
  pairs_mask:u64 = const() {"value":6148914691236517205}
  pairs_subtrahend:u64 = bit.and(pairs_high,pairs_mask)
  pairs:u64 = int.sub.wrap(word,pairs_subtrahend)
  shift_two:u64 = const() {"value":2}
  quads_high:u64 = int.shr.checked(pairs,shift_two)
  quads_mask:u64 = const() {"value":3689348814741910323}
  quads_low_part:u64 = bit.and(pairs,quads_mask)
  quads_high_part:u64 = bit.and(quads_high,quads_mask)
  quads:u64 = int.add.wrap(quads_low_part,quads_high_part)
  shift_four:u64 = const() {"value":4}
  bytes_high:u64 = int.shr.checked(quads,shift_four)
  bytes_sum:u64 = int.add.wrap(quads,bytes_high)
  bytes_mask:u64 = const() {"value":1085102592571150095}
  bytes_count:u64 = bit.and(bytes_sum,bytes_mask)
  shift_eight:u64 = const() {"value":8}
  halfwords_high:u64 = int.shr.checked(bytes_count,shift_eight)
  halfwords:u64 = int.add.wrap(bytes_count,halfwords_high)
  shift_sixteen:u64 = const() {"value":16}
  words_high:u64 = int.shr.checked(halfwords,shift_sixteen)
  words:u64 = int.add.wrap(halfwords,words_high)
  shift_thirty_two:u64 = const() {"value":32}
  whole_high:u64 = int.shr.checked(words,shift_thirty_two)
  whole:u64 = int.add.wrap(words,whole_high)
  result_mask:u64 = const() {"value":255}
  result:u64 = bit.and(whole,result_mask)
  ret(result)
end
'''

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def json_bytes(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()

def source_paths():
    paths = [row["path"] for row in PINS] + list(NEW_INPUTS)
    assert len(paths) == len(set(paths)) == 32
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
    header = inputs[HEADER].decode("ascii")
    result = {}
    for name, expected in EXPECTED_FUNCTIONS.items():
        pattern = r"^unsigned (?:int|long) " + re.escape(name) + r"\([^\n]*\)\n\{\n.*?^\}"
        rows = re.findall(pattern, header, re.M | re.S)
        if len(rows) != 1 or re.sub(r"\s+", "", rows[0]) != expected:
            raise ValueError("complete Linux conditional definition changed: " + name)
        result[name] = rows[0]
    types = inputs["tests/linux_reference/hweight_locked/include/uapi/asm-generic/int-ll64.h"].decode()
    for pattern in (r"typedef unsigned int __u32;", r"typedef unsigned long long __u64;"):
        if pattern not in types:
            raise ValueError("fixed Linux unsigned type")
    generic = inputs["tests/linux_reference/hweight_locked/include/asm-generic/bitops/arch_hweight.h"].decode()
    for width in WIDTHS:
        if "return __sw_hweight" + str(width) + "(w);" not in generic:
            raise ValueError("complete generic software wrapper")
    word = inputs["tests/linux_reference/hweight_locked/include/asm-generic/bitsperlong.h"].decode()
    if "#ifdef CONFIG_64BIT" not in word or "#define BITS_PER_LONG 64" not in word:
        raise ValueError("fixed word-size conditional")
    compiler = inputs[FIXTURES + "generate_hia_selfhost.py.txt"].decode()
    if '"u64": 1' not in compiler:
        raise ValueError("existing scalar code")
    for op in ("int.add.wrap", "int.sub.wrap", "bit.and", "int.shr.checked"):
        if ("@" + op + "@") not in compiler or ("'" + op + "'") not in compiler:
            raise ValueError("locked compiler scalar operation: " + op)
    effects = inputs[FIXTURES + "hia_selfhost_effects.py.txt"].decode()
    if '"int.shr.checked": 8' not in effects or "def require_effects(" not in effects:
        raise ValueError("unchanged checked-shift effect obligation")
    parent = inputs[FIXTURES + "scalar-parent.hepta.txt"].decode()
    if "\n\n" in parent or "value:u64) -> (u64)" not in parent:
        raise ValueError("fixed scalar-only syntax precedent")
    return result

def render():
    source = HIA_SOURCE.encode("ascii")
    assert b"\n\n" not in source and source.endswith(b"end\n")
    return source

def make_lock(inputs):
    definitions = linux_definitions(inputs)
    return {
        "schema": "heptakernel.linux-hweight-v1-source-lock.v1",
        "repository": "gregkh/linux", "commit": LINUX_COMMIT,
        "selection": {"architecture": "x86_64", "abi": "LP64", "CONFIG_64BIT": True,
                      "BITS_PER_LONG": 64, "implementation": "software non-fast-multiplier branch"},
        "scope": "Complete four software definitions, every conditional branch in lib/hweight.c, and selected integer/header evidence; not a recursive C or Kconfig closure.",
        "files": [{**row, "local_path": row["path"]} for row in PINS if row["repository"] == "gregkh/linux"],
        "definitions": {name: {"text": body, **identity(body.encode())} for name, body in definitions.items()},
        "other_branches": "Controls compare fixed C fast-multiplier and BITS_PER_LONG=32 decomposition with the independent per-bit oracle. This is not a C build.",
    }

def make_abi():
    source = render()
    exports = []
    for width, name in zip(WIDTHS, EXPORTS):
        exports.append({"name": name, "linux_name": "__sw_hweight" + str(width),
                        "parameters": ["value:u64"], "parameter_codes": [1],
                        "scalar_register_words": 1, "result": "u64", "result_code": 1,
                        "effects": ["trap"], "effect_mask": 8, "metadata_contract": 1,
                        "selected_bits": width, "c_parameter_bits": 64 if width == 64 else 32,
                        "result_range": [0, width]})
    return {
        "schema": "heptakernel.native-linux-hweight-v1-abi.v1", "source": SOURCE_REL,
        "source_identity": identity(source), "profile": PROFILE, "metadata_contract": 1,
        "linux_reference": {"commit": LINUX_COMMIT, "lock": LOCK_REL},
        "linux_source_lock": LOCK_REL, "export_count": 4, "exports": exports,
        "import_count": 0, "imports": [], "buffers": 0, "state": 0,
        "record_count_expected": 4, "metadata_bytes_expected": 32 + 320 * 4,
        "relocations_expected": 0,
        "input_domain": "Every raw u64 word. The first three C unsigned-int parameters normalize to low32; their results count only the selected low8, low16 or low32 bits.",
        "output_encoding": "Zero-extended unsigned population count; exact integer data in [0,N], never errno or bool.",
        "arithmetic": "Unsigned modulo2^64 operations with explicit masks preserve the pinned software C result. No signed arithmetic is used.",
        "effect_contract": "int.shr.checked requires the existing trap effect8. Canonical shifts are constants1,2,4,8,16,32, all below64; every raw input returns and no memory is read or written.",
        "source_counts": {"functions": len(re.findall(rb"(?m)^fn ", source)),
                          "blocks": len(re.findall(rb"(?m)^block ", source)),
                          "instructions": sum(line.startswith(b"  ") for line in source.splitlines())},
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
    if abi["source_counts"] != {"functions": 4, "blocks": 4, "instructions": 100}:
        raise ValueError("complete hweight source count")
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
