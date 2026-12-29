#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author a bounded ordinary get_options adapter; source data only."""
from __future__ import annotations
import argparse,hashlib,json,re,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions are required")
ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/"src/linux_cmdline_options_v1.hepta"
ABI=ROOT/"compatibility/native-linux-cmdline-options-v1-abi.json"
LOCK=ROOT/"compatibility/native-linux-cmdline-options-v1-linux-source-lock.json"
LOCKED="tests/linux_reference/cmdline_options_v1_locked"
PARENT=ROOT/"tests/fixtures/linux_cmdline_options_v1/typed-author-parent.py.txt"
SOURCE_PARENT=ROOT/"tests/fixtures/linux_cmdline_options_v1/scalar-source-parent.hepta.txt"
EVALUATOR_PARENT=ROOT/"tests/fixtures/linux_cmdline_options_v1/typed-evaluator-parent.py.txt"
LINUX_COMMIT="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
BASE_COMMIT="e9b680f0c96466f6cf9bde09fb5b20ea61105da3"
EXPORT="native_linux_get_options_v1"
EXPORTS=(EXPORT,)
VARIANTS=("correct","range-diff-wrap","drop-attempt-write","unsigned-count-guard")
MASK64=(1<<64)-1
MASK32=(1<<32)-1
HIA_BAD_SHAPE=(-256)&MASK64
BAD_SHAPE=HIA_BAD_SHAPE
IDENTIFIER=r"[A-Za-z_][A-Za-z0-9_]*"
SIGNATURES=json.loads("{\"native_linux_get_options_v1\":[\"readbuf\",\"u64\",\"mutbuf\"],\"cmdline_options_v1_option\":[\"readbuf\",\"u64\",\"u64\"],\"cmdline_options_v1_get_range\":[\"readbuf\",\"u64\",\"u64\",\"mutbuf\",\"u64\",\"u64\",\"u64\"],\"cmdline_options_v1_number\":[\"readbuf\",\"u64\",\"u64\"],\"cmdline_options_v1_range_diff\":[\"u64\",\"u64\"],\"cmdline_options_v1_first_nul\":[\"readbuf\"],\"cmdline_options_v1_digit\":[\"u64\"],\"cmdline_options_v1_radix\":[\"readbuf\",\"u64\",\"u64\"],\"cmdline_options_v1_integer_end\":[\"readbuf\",\"u64\",\"u64\",\"u64\"],\"cmdline_options_v1_integer_value\":[\"readbuf\",\"u64\",\"u64\",\"u64\"],\"cmdline_options_v1_store\":[\"mutbuf\",\"usize\",\"u64\",\"usize\"]}")
EFFECTS=json.loads("{\"native_linux_get_options_v1\":[\"read\",\"write\",\"trap\"],\"cmdline_options_v1_option\":[\"read\",\"trap\"],\"cmdline_options_v1_get_range\":[\"read\",\"write\",\"trap\"],\"cmdline_options_v1_number\":[\"read\",\"trap\"],\"cmdline_options_v1_range_diff\":[],\"cmdline_options_v1_first_nul\":[\"read\",\"trap\"],\"cmdline_options_v1_digit\":[],\"cmdline_options_v1_radix\":[\"read\",\"trap\"],\"cmdline_options_v1_integer_end\":[\"read\",\"trap\"],\"cmdline_options_v1_integer_value\":[\"read\",\"trap\"],\"cmdline_options_v1_store\":[\"write\",\"trap\"]}")
ORIGINALS=json.loads("[{\"bytes\":6720,\"git_blob\":\"40b98d943a9ae5e670fb2912174b65c2eb43ce0a\",\"local_path\":\"tests/linux_reference/cmdline_options_v1_locked/lib/cmdline.c\",\"sha256\":\"ab8dea19d720ea8ea974a090e63f927ac7f8d2a37241732875b8b5abbbf1083e\",\"upstream_path\":\"lib/cmdline.c\",\"url\":\"https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/lib/cmdline.c\"},{\"bytes\":92468,\"git_blob\":\"1d95ab9314bf7d16623129d51930a0e17cd60bd6\",\"local_path\":\"tests/linux_reference/cmdline_options_v1_locked/lib/vsprintf.c\",\"sha256\":\"39d2056dda73b272f199b00b691c370e7204ebebb180a26e83c6db3c44c5ca6c\",\"upstream_path\":\"lib/vsprintf.c\",\"url\":\"https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/lib/vsprintf.c\"},{\"bytes\":14368,\"git_blob\":\"bac1c057e1b0daade671176d252c0e4a1ae73c89\",\"local_path\":\"tests/linux_reference/cmdline_options_v1_locked/lib/kstrtox.c\",\"sha256\":\"b2b52e31906d7a0e7231d5abf4713a13c91bf398ffa39fcc0ea937187cb606e8\",\"upstream_path\":\"lib/kstrtox.c\",\"url\":\"https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/lib/kstrtox.c\"},{\"bytes\":833,\"git_blob\":\"73dee79fd8ed2ad72aaae8b9c27ec55054fd2e2b\",\"local_path\":\"tests/linux_reference/cmdline_options_v1_locked/lib/kstrtox.h\",\"sha256\":\"7af24f296c90d0fb561f5f8d5daa893e315042d16c21af71d79e0f03e3ee3a8c\",\"upstream_path\":\"lib/kstrtox.h\",\"url\":\"https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/lib/kstrtox.h\"},{\"bytes\":1426,\"git_blob\":\"c819fe269eb2b6b60f9b70acf966307b50d45dc0\",\"local_path\":\"tests/linux_reference/cmdline_options_v1_locked/lib/ctype.c\",\"sha256\":\"1675d7654e76e66979b031d05570f73438f1f3808fca8c6f1d51274181ad2d59\",\"upstream_path\":\"lib/ctype.c\",\"url\":\"https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/lib/ctype.c\"},{\"bytes\":9362,\"git_blob\":\"12b85f255b651c2acfb54d8dfdf7991563a6fc8a\",\"local_path\":\"tests/linux_reference/cmdline_options_v1_locked/lib/tests/cmdline_kunit.c\",\"sha256\":\"84f38a99a481f078a93240be12fb3975fca69fca1e8cf22d78dace6a66258ed8\",\"upstream_path\":\"lib/tests/cmdline_kunit.c\",\"url\":\"https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/lib/tests/cmdline_kunit.c\"},{\"bytes\":6096,\"git_blob\":\"24414c79e59abec64ce4befc14db7f24b001ba92\",\"local_path\":\"tests/linux_reference/cmdline_options_v1_locked/include/linux/kernel.h\",\"sha256\":\"e68328a050fb0101556f4c2267bad00ee6a433942c31accee5f8a337a2fb44a8\",\"upstream_path\":\"include/linux/kernel.h\",\"url\":\"https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/kernel.h\"},{\"bytes\":6840,\"git_blob\":\"b41b9736886ff043f13bceb676e829603f128548\",\"local_path\":\"tests/linux_reference/cmdline_options_v1_locked/include/linux/kstrtox.h\",\"sha256\":\"5f3dec3121a7aa0d1ae3ad9b7001f502bb056a136e2f2e296c408fd6cabea171\",\"upstream_path\":\"include/linux/kstrtox.h\",\"url\":\"https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/kstrtox.h\"},{\"bytes\":19201,\"git_blob\":\"5702daca4326b7ebbfcecf6a84f710fe75ef8542\",\"local_path\":\"tests/linux_reference/cmdline_options_v1_locked/include/linux/string.h\",\"sha256\":\"4dbc380b35f81d4e3992abae48fbb23b4f392fd28f633d0d96114be166d5dfd5\",\"upstream_path\":\"include/linux/string.h\",\"url\":\"https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/string.h\"},{\"bytes\":1912,\"git_blob\":\"bc95aef2219cf43437acca25f190bdf50ee54c4c\",\"local_path\":\"tests/linux_reference/cmdline_options_v1_locked/include/linux/ctype.h\",\"sha256\":\"eb8af725f1e42866009e36ed110bc03d0b6e3eb522b475573e7226530f803d50\",\"upstream_path\":\"include/linux/ctype.h\",\"url\":\"https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/ctype.h\"},{\"bytes\":20051,\"git_blob\":\"a8cb6319b4fb7cffea42067464e4de817f8c3761\",\"local_path\":\"tests/linux_reference/cmdline_options_v1_locked/include/linux/overflow.h\",\"sha256\":\"2fe83917dd2718dec8a52c5eb0bb20b4e4bf6e2b2588c9e1a4d36c8a7d97dd3d\",\"upstream_path\":\"include/linux/overflow.h\",\"url\":\"https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/overflow.h\"},{\"bytes\":1021,\"git_blob\":\"0562dc51435e2dc1930f74ea435abd853f755cd6\",\"local_path\":\"tests/linux_reference/cmdline_options_v1_locked/include/linux/args.h\",\"sha256\":\"7b9a0b517d98542fedb701fe867d1902db041c3d7c50f95cffabbf04a253d1fd\",\"upstream_path\":\"include/linux/args.h\",\"url\":\"https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/args.h\"},{\"bytes\":7039,\"git_blob\":\"53e0adca4b9fb516e5b7bbcaadeced855fa567b2\",\"local_path\":\"tests/linux_reference/cmdline_options_v1_locked/include/linux/types.h\",\"sha256\":\"d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6\",\"upstream_path\":\"include/linux/types.h\",\"url\":\"https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/types.h\"},{\"bytes\":809,\"git_blob\":\"38eb7f6f7e880125ca0afb02f71d4d440b87e8a9\",\"local_path\":\"tests/linux_reference/cmdline_options_v1_locked/include/linux/limits.h\",\"sha256\":\"0ed7dfdba324e0ce1fc732cd580338a2535727cc6a2103af9fbe027601092e33\",\"upstream_path\":\"include/linux/limits.h\",\"url\":\"https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/limits.h\"},{\"bytes\":1999,\"git_blob\":\"f1f1a055b0471fff4e33927069907b5df68e2a6c\",\"local_path\":\"tests/linux_reference/cmdline_options_v1_locked/include/linux/sizes.h\",\"sha256\":\"9aeebd2f071d26f4d74657b8331d75299d530742516864bb7913e0178a876f72\",\"upstream_path\":\"include/linux/sizes.h\",\"url\":\"https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/sizes.h\"},{\"upstream_path\":\"Makefile\",\"local_path\":\"tests/linux_reference/cmdline_options_v1_locked/Makefile\",\"bytes\":81061,\"sha256\":\"a22fc6cb004a4379d2675514a9b90d3a13798d1d9284690ca80253b54c4a8d77\",\"git_blob\":\"05c5b682ad50889915dcd3dd242e9eb00ae5d4a8\",\"url\":\"https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/Makefile\"}]")
DONORS=json.loads("[{\"repository\":\"TrillionniumFoundation/HeptaKernel\",\"commit\":\"68282f816c68b891d83956f93521f87afaeef173\",\"upstream_path\":\"tools/author_linux_cmdline_scalar_v1.py\",\"local_path\":\"tests/fixtures/linux_cmdline_options_v1/typed-author-parent.py.txt\",\"bytes\":57737,\"sha256\":\"4a25e5adcd9f956f6371397b32371cd1f64ba629d56f0faadf035e26b3afdb83\",\"git_blob\":\"afaed1a0bfdc2dee59026765a8423edabb1399fa\"},{\"repository\":\"TrillionniumFoundation/HeptaKernel\",\"commit\":\"68282f816c68b891d83956f93521f87afaeef173\",\"upstream_path\":\"tests/linux_cmdline_scalar_v1_source_eval.py\",\"local_path\":\"tests/fixtures/linux_cmdline_options_v1/typed-evaluator-parent.py.txt\",\"bytes\":18707,\"sha256\":\"9e8cf035b07169be40d1c42e92c11644afb107484389f1a24f41cea7e0c19fc4\",\"git_blob\":\"e2a29d961485fcf241ce7933278078e21e42d3f1\"},{\"repository\":\"TrillionniumFoundation/HeptaKernel\",\"commit\":\"68282f816c68b891d83956f93521f87afaeef173\",\"upstream_path\":\"src/linux_cmdline_scalar_v1.hepta\",\"local_path\":\"tests/fixtures/linux_cmdline_options_v1/scalar-source-parent.hepta.txt\",\"bytes\":19293,\"sha256\":\"90424ceaf4956b9ecdd5ed8e93ad82a649d083e9faf1731af4d3baf9211be43e\",\"git_blob\":\"453221cdce76bdc3a95ad69e66f7b8c598f86748\"}]")
COMPILER_DOCUMENTS=json.loads("[{\"bytes\":1495,\"git_blob\":\"12b86f7c70f6aa5017b5fac8aa447813e74c7a08\",\"sha256\":\"be3a3ec7aabf148b1b5c822bc3644f320eedbe6016268e0c600111cc40842420\",\"local_path\":\"tests/fixtures/linux_cmdline_options_v1/compiler-semantics.json\"},{\"bytes\":32032,\"git_blob\":\"8a7959f76480977b2516b3038b881e56b13eee98\",\"sha256\":\"ece6382350bb2abb48dee1f76d7e3a6cd54324731d852d263bccfb665e9319bc\",\"local_path\":\"tests/fixtures/linux_cmdline_options_v1/compiler-source-retrieval.json\"}]")
REGIONS=json.loads("[{\"byte_offset\":2057,\"bytes\":610,\"function\":\"simple_strntoull\",\"sha256\":\"687ca1942c16f2c304ca58967b07e09f5278307d3bb20bbe7edc7ccc110f30d9\",\"source_bytes\":92468,\"source_git_blob\":\"1d95ab9314bf7d16623129d51930a0e17cd60bd6\",\"source_line_end\":101,\"source_line_start\":78,\"source_local_path\":\"tests/linux_reference/cmdline_options_v1_locked/lib/vsprintf.c\",\"source_sha256\":\"39d2056dda73b272f199b00b691c370e7204ebebb180a26e83c6db3c44c5ca6c\",\"source_upstream_path\":\"lib/vsprintf.c\"},{\"byte_offset\":2939,\"bytes\":147,\"function\":\"simple_strtoull\",\"sha256\":\"79c362fa79b3ad045061cca417031b6d0f690e5ed0de7b37f0f06c147b00454c\",\"source_bytes\":92468,\"source_git_blob\":\"1d95ab9314bf7d16623129d51930a0e17cd60bd6\",\"source_line_end\":115,\"source_line_start\":111,\"source_local_path\":\"tests/linux_reference/cmdline_options_v1_locked/lib/vsprintf.c\",\"source_sha256\":\"39d2056dda73b272f199b00b691c370e7204ebebb180a26e83c6db3c44c5ca6c\",\"source_upstream_path\":\"lib/vsprintf.c\"},{\"byte_offset\":3383,\"bytes\":122,\"function\":\"simple_strtoul\",\"sha256\":\"f161219299b8fee30faee3cfa0c92066fa923bf4d14dc4b8aa7bce107638642f\",\"source_bytes\":92468,\"source_git_blob\":\"1d95ab9314bf7d16623129d51930a0e17cd60bd6\",\"source_line_end\":129,\"source_line_start\":126,\"source_local_path\":\"tests/linux_reference/cmdline_options_v1_locked/lib/vsprintf.c\",\"source_sha256\":\"39d2056dda73b272f199b00b691c370e7204ebebb180a26e83c6db3c44c5ca6c\",\"source_upstream_path\":\"lib/vsprintf.c\"},{\"byte_offset\":3796,\"bytes\":175,\"function\":\"simple_strtol\",\"sha256\":\"658242254f05c8910e5bee053b7b2a3de35545f80b0728c13de271a7ea45ec7d\",\"source_bytes\":92468,\"source_git_blob\":\"1d95ab9314bf7d16623129d51930a0e17cd60bd6\",\"source_line_end\":146,\"source_line_start\":140,\"source_local_path\":\"tests/linux_reference/cmdline_options_v1_locked/lib/vsprintf.c\",\"source_sha256\":\"39d2056dda73b272f199b00b691c370e7204ebebb180a26e83c6db3c44c5ca6c\",\"source_upstream_path\":\"lib/vsprintf.c\"}]")
INHERITED_HELPERS=json.loads("[{\"donor_function\":\"cmdline_scalar_v1_first_nul\",\"function\":\"cmdline_options_v1_first_nul\",\"donor_bytes\":1034,\"donor_sha256\":\"41f709a8330f8ccbf4c92242bee70baee6d003ab833b2bbc99607b4fd21059fc\",\"bytes\":1035,\"sha256\":\"0168d5c0047d34b68a1e9813364dc45a21767e4476e3e2e0ea28da18e63ca42f\",\"transformation\":\"Function namespace cmdline_scalar_v1_ -> cmdline_options_v1_ only; every remaining byte unchanged.\"},{\"donor_function\":\"cmdline_scalar_v1_digit\",\"function\":\"cmdline_options_v1_digit\",\"donor_bytes\":977,\"donor_sha256\":\"321f5d524df0e0e8de2bcb13c76186d3c7267b7772ef656ba8a17eec237780c2\",\"bytes\":978,\"sha256\":\"3c40af356e114c46f65dec04e9d48d4cc4802cefa2b90d4176109052170ef544\",\"transformation\":\"Function namespace cmdline_scalar_v1_ -> cmdline_options_v1_ only; every remaining byte unchanged.\"},{\"donor_function\":\"cmdline_scalar_v1_radix\",\"function\":\"cmdline_options_v1_radix\",\"donor_bytes\":2361,\"donor_sha256\":\"521765abd39ed0ea71de781411cc20db0618e0449d17eaa4eb4628878c974acf\",\"bytes\":2363,\"sha256\":\"f9af33b3b2df1107207e430a3e967508575b15d22c7f16760c5b5f966b08b99f\",\"transformation\":\"Function namespace cmdline_scalar_v1_ -> cmdline_options_v1_ only; every remaining byte unchanged.\"},{\"donor_function\":\"cmdline_scalar_v1_integer_end\",\"function\":\"cmdline_options_v1_integer_end\",\"donor_bytes\":1091,\"donor_sha256\":\"ba7839620698f78ea1fe80a7f20267e3edbbc18e57ef31fa71cee037c37c7b80\",\"bytes\":1093,\"sha256\":\"10b2341bcdd7d741bc427f3d2fbcd0b00604a5e2074ddac309c6a3b2411f2fa8\",\"transformation\":\"Function namespace cmdline_scalar_v1_ -> cmdline_options_v1_ only; every remaining byte unchanged.\"},{\"donor_function\":\"cmdline_scalar_v1_integer_value\",\"function\":\"cmdline_options_v1_integer_value\",\"donor_bytes\":2329,\"donor_sha256\":\"32ba8ff1eb80a63a72474d965f2a88347c8324cc9fdbb55241acc4e547cff4fd\",\"bytes\":2331,\"sha256\":\"836ecd4420ff171c5c31e08f7f348b46bc0484fdb3892aec474a67abf98d6ca4\",\"transformation\":\"Function namespace cmdline_scalar_v1_ -> cmdline_options_v1_ only; every remaining byte unchanged.\"},{\"donor_function\":\"cmdline_scalar_v1_store\",\"function\":\"cmdline_options_v1_store\",\"donor_bytes\":1091,\"donor_sha256\":\"f731dae772db08fc7ce69d91bb3e22a1a48aa51c3f57feba0b7c9f896a3b251a\",\"bytes\":1092,\"sha256\":\"f5370f673fff80ce6f3f20a46cc199a12afc116c926e1b8f9358b1b329ab97b3\",\"transformation\":\"Function namespace cmdline_scalar_v1_ -> cmdline_options_v1_ only; every remaining byte unchanged.\"}]")
MUTATIONS=json.loads("{\"range-diff-wrap\":{\"function\":\"cmdline_options_v1_range_diff\",\"before\":\"  v10:u64 = select(v9,v8,v7)\",\"after\":\"  v10:u64 = select(v9,v7,v7)\"},\"drop-attempt-write\":{\"function\":\"native_linux_get_options_v1\",\"before\":\"  v50:usize = const() {\\\"value\\\":4}\",\"after\":\"  v50:usize = const() {\\\"value\\\":0}\"},\"unsigned-count-guard\":{\"function\":\"native_linux_get_options_v1\",\"before\":\"  v81:bool = bool.or(v79,v80)\",\"after\":\"  v81:bool = bool.or(v80,v80)\"}}")
CORRECT_SOURCE="""hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_get_options_v1)
fn native_linux_get_options_v1(captured:readbuf,raw_nints:u64,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(captured:readbuf,raw_nints:u64,output:mutbuf)
  v0:usize = buffer.len(captured)
  v1:usize = buffer.len(output)
  v2:usize = const() {"value":4096}
  v3:usize = const() {"value":4}
  v4:bool = compare.gt(v0,v2)
  v5:bool = compare.lt(v1,v3)
  v6:bool = compare.gt(v1,v2)
  v7:bool = bool.or(v5,v6)
  v8:bool = bool.or(v4,v7)
  branch v8 bad_shape() capacity(captured,raw_nints,output,v1)
block capacity(capacity_captured:readbuf,capacity_raw_nints:u64,capacity_output:mutbuf,capacity_output_length:usize)
  v9:u64 = const() {"value":4294967295}
  v10:u64 = bit.and(capacity_raw_nints,v9)
  v11:usize = const() {"value":2}
  v12:usize = int.shr.checked(capacity_output_length,v11)
  v13:u64 = int.cast(v12) {"mode":"wrap"}
  v14:u64 = const() {"value":2147483648}
  v15:bool = compare.lt(v10,v14)
  v16:bool = compare.gt(v10,v13)
  v17:bool = bool.and(v15,v16)
  branch v17 bad_shape() quick_check(capacity_captured,v10,capacity_output)
block quick_check(quick_check_captured:readbuf,quick_check_nints:u64,quick_check_output:mutbuf)
  v18:u64 = const() {"value":1}
  v19:u64 = const() {"value":2147483648}
  v20:bool = compare.ge(quick_check_nints,v19)
  v21:bool = compare.eq(quick_check_nints,v18)
  v22:bool = bool.or(v20,v21)
  branch v22 quick(quick_check_output) scan(quick_check_captured,quick_check_nints,quick_check_output)
block quick(quick_output:mutbuf)
  v23:u64 = const() {"value":1}
  v24:u64 = const() {"value":0}
  jump finish(quick_output,v23,v24)
block scan(scan_captured:readbuf,scan_nints:u64,scan_output:mutbuf)
  v25:u64 = call(scan_captured) {"function":"cmdline_options_v1_first_nul"}
  v26:u64 = const() {"value":18446744073709551615}
  v27:bool = compare.eq(v25,v26)
  branch v27 bad_shape() initialize(scan_captured,scan_nints,scan_output,v25)
block initialize(initialize_captured:readbuf,initialize_nints:u64,initialize_output:mutbuf,initialize_nul:u64)
  v28:u64 = const() {"value":1}
  v29:u64 = const() {"value":0}
  jump loop(initialize_captured,initialize_nints,initialize_output,initialize_nul,v28,v29)
block loop(loop_captured:readbuf,loop_nints:u64,loop_output:mutbuf,loop_nul:u64,loop_i:u64,loop_cursor:u64)
  v30:u64 = const() {"value":0}
  v31:bool = compare.eq(loop_nints,v30)
  v32:bool = compare.lt(loop_i,loop_nints)
  v33:bool = bool.or(v31,v32)
  branch v33 nonempty(loop_captured,loop_nints,loop_output,loop_nul,loop_i,loop_cursor) finish(loop_output,loop_i,loop_cursor)
block nonempty(nonempty_captured:readbuf,nonempty_nints:u64,nonempty_output:mutbuf,nonempty_nul:u64,nonempty_i:u64,nonempty_cursor:u64)
  v34:bool = compare.lt(nonempty_cursor,nonempty_nul)
  branch v34 option_call(nonempty_captured,nonempty_nints,nonempty_output,nonempty_nul,nonempty_i,nonempty_cursor) finish(nonempty_output,nonempty_i,nonempty_cursor)
block option_call(option_call_captured:readbuf,option_call_nints:u64,option_call_output:mutbuf,option_call_nul:u64,option_call_i:u64,option_call_cursor:u64)
  v35:u64 = call(option_call_captured,option_call_cursor,option_call_nul) {"function":"cmdline_options_v1_option"}
  jump unpack(option_call_captured,option_call_nints,option_call_output,option_call_nul,option_call_i,option_call_cursor,v35)
block unpack(unpack_captured:readbuf,unpack_nints:u64,unpack_output:mutbuf,unpack_nul:u64,unpack_i:u64,unpack_cursor:u64,unpack_packed:u64)
  v36:u64 = const() {"value":4294967295}
  v37:u64 = bit.and(unpack_packed,v36)
  v38:u64 = const() {"value":32}
  v39:u64 = int.shr.checked(unpack_packed,v38)
  v40:u64 = const() {"value":65535}
  v41:u64 = bit.and(v39,v40)
  v42:u64 = const() {"value":48}
  v43:u64 = int.shr.checked(unpack_packed,v42)
  v44:u64 = const() {"value":0}
  v45:bool = compare.eq(unpack_nints,v44)
  v46:u64 = select(v45,v44,unpack_i)
  jump attempt(unpack_captured,unpack_nints,unpack_output,unpack_nul,unpack_i,v41,v46,v37,v43)
block attempt(attempt_captured:readbuf,attempt_nints:u64,attempt_output:mutbuf,attempt_nul:u64,attempt_i:u64,attempt_cursor:u64,attempt_slot:u64,attempt_value:u64,attempt_status:u64)
  v47:u64 = const() {"value":4}
  v48:u64 = int.mul.wrap(attempt_slot,v47)
  v49:usize = int.cast(v48) {"mode":"wrap"}
  v50:usize = const() {"value":4}
  v51:u64 = call(attempt_output,v49,attempt_value,v50) {"function":"cmdline_options_v1_store"}
  v52:u64 = const() {"value":0}
  v53:bool = compare.eq(attempt_status,v52)
  branch v53 finish(attempt_output,attempt_i,attempt_cursor) range_check(attempt_captured,attempt_nints,attempt_output,attempt_nul,attempt_i,attempt_cursor,attempt_slot,attempt_value,attempt_status)
block range_check(range_check_captured:readbuf,range_check_nints:u64,range_check_output:mutbuf,range_check_nul:u64,range_check_i:u64,range_check_cursor:u64,range_check_slot:u64,range_check_value:u64,range_check_status:u64)
  v54:u64 = const() {"value":3}
  v55:bool = compare.eq(range_check_status,v54)
  branch v55 range_setup(range_check_captured,range_check_nints,range_check_output,range_check_nul,range_check_i,range_check_cursor,range_check_slot,range_check_value) advance(range_check_captured,range_check_nints,range_check_output,range_check_nul,range_check_i,range_check_cursor,range_check_status)
block advance(advance_captured:readbuf,advance_nints:u64,advance_output:mutbuf,advance_nul:u64,advance_i:u64,advance_cursor:u64,advance_status:u64)
  v56:u64 = const() {"value":1}
  v57:u64 = int.add.wrap(advance_i,v56)
  v58:u64 = const() {"value":4294967295}
  v59:u64 = bit.and(v57,v58)
  v60:bool = compare.eq(advance_status,v56)
  branch v60 finish(advance_output,v59,advance_cursor) loop(advance_captured,advance_nints,advance_output,advance_nul,v59,advance_cursor)
block range_setup(range_setup_captured:readbuf,range_setup_nints:u64,range_setup_output:mutbuf,range_setup_nul:u64,range_setup_i:u64,range_setup_cursor:u64,range_setup_slot:u64,range_setup_value:u64)
  v61:u64 = const() {"value":0}
  v62:bool = compare.eq(range_setup_nints,v61)
  v63:u64 = int.sub.wrap(range_setup_nints,range_setup_i)
  v64:u64 = select(v62,v61,v63)
  v65:u64 = const() {"value":1}
  v66:u64 = int.add.wrap(range_setup_cursor,v65)
  v67:u64 = call(range_setup_captured,v66,range_setup_nul,range_setup_output,range_setup_slot,range_setup_value,v64) {"function":"cmdline_options_v1_get_range"}
  jump range_result(range_setup_captured,range_setup_nints,range_setup_output,range_setup_nul,range_setup_i,v66,v64,v67)
block range_result(range_result_captured:readbuf,range_result_nints:u64,range_result_output:mutbuf,range_result_nul:u64,range_result_i:u64,range_result_cursor:u64,range_result_remaining:u64,range_result_diff:u64)
  v68:u64 = const() {"value":2147483648}
  v69:bool = compare.ge(range_result_diff,v68)
  branch v69 finish(range_result_output,range_result_i,range_result_cursor) range_capacity(range_result_captured,range_result_nints,range_result_output,range_result_nul,range_result_i,range_result_cursor,range_result_remaining,range_result_diff)
block range_capacity(range_capacity_captured:readbuf,range_capacity_nints:u64,range_capacity_output:mutbuf,range_capacity_nul:u64,range_capacity_i:u64,range_capacity_cursor:u64,range_capacity_remaining:u64,range_capacity_diff:u64)
  v70:u64 = const() {"value":0}
  v71:bool = compare.ne(range_capacity_nints,v70)
  v72:bool = compare.gt(range_capacity_diff,range_capacity_remaining)
  v73:bool = bool.and(v71,v72)
  branch v73 finish(range_capacity_output,range_capacity_nints,range_capacity_cursor) range_guard(range_capacity_captured,range_capacity_nints,range_capacity_output,range_capacity_nul,range_capacity_i,range_capacity_cursor,range_capacity_diff)
block range_guard(range_guard_captured:readbuf,range_guard_nints:u64,range_guard_output:mutbuf,range_guard_nul:u64,range_guard_i:u64,range_guard_cursor:u64,range_guard_diff:u64)
  v74:u64 = const() {"value":2147483647}
  v75:u64 = int.sub.wrap(v74,range_guard_i)
  v76:u64 = const() {"value":4294967295}
  v77:u64 = bit.and(v75,v76)
  v78:u64 = const() {"value":2147483648}
  v79:bool = compare.ge(v77,v78)
  v80:bool = compare.ge(range_guard_diff,v77)
  v81:bool = bool.or(v79,v80)
  branch v81 finish(range_guard_output,range_guard_i,range_guard_cursor) range_advance(range_guard_captured,range_guard_nints,range_guard_output,range_guard_nul,range_guard_i,range_guard_cursor,range_guard_diff)
block range_advance(range_advance_captured:readbuf,range_advance_nints:u64,range_advance_output:mutbuf,range_advance_nul:u64,range_advance_i:u64,range_advance_cursor:u64,range_advance_diff:u64)
  v82:u64 = const() {"value":1}
  v83:u64 = int.sub.wrap(range_advance_diff,v82)
  v84:u64 = int.add.wrap(range_advance_i,v83)
  v85:u64 = const() {"value":4294967295}
  v86:u64 = bit.and(v84,v85)
  v87:u64 = int.add.wrap(v86,v82)
  v88:u64 = bit.and(v87,v85)
  jump loop(range_advance_captured,range_advance_nints,range_advance_output,range_advance_nul,v88,range_advance_cursor)
block finish(finish_output:mutbuf,finish_i:u64,finish_cursor:u64)
  v89:u64 = const() {"value":1}
  v90:u64 = int.sub.wrap(finish_i,v89)
  v91:u64 = const() {"value":4294967295}
  v92:u64 = bit.and(v90,v91)
  v93:usize = const() {"value":0}
  v94:usize = const() {"value":4}
  v95:u64 = call(finish_output,v93,v92,v94) {"function":"cmdline_options_v1_store"}
  ret(finish_cursor)
block bad_shape()
  v96:u64 = const() {"value":18446744073709551360}
  ret(v96)
end
fn cmdline_options_v1_option(captured:readbuf,index:u64,nul:u64) -> (u64) effects(read,trap) entry(start)
block start(captured:readbuf,index:u64,nul:u64)
  v0:u64 = call(captured,index,nul) {"function":"cmdline_options_v1_number"}
  v1:u64 = const() {"value":4294967295}
  v2:u64 = bit.and(v0,v1)
  v3:u64 = const() {"value":32}
  v4:u64 = int.shr.checked(v0,v3)
  v5:u64 = const() {"value":65535}
  v6:u64 = bit.and(v4,v5)
  v7:u64 = const() {"value":48}
  v8:u64 = int.shr.checked(v0,v7)
  v9:u64 = const() {"value":0}
  v10:bool = compare.ne(v8,v9)
  branch v10 limit(captured,nul,v2,v6) pack(v2,v6,v9)
block limit(limit_captured:readbuf,limit_nul:u64,limit_value:u64,limit_end:u64)
  v11:bool = compare.lt(limit_end,limit_nul)
  branch v11 delimiter(limit_captured,limit_value,limit_end) ordinary(limit_value,limit_end)
block delimiter(delimiter_captured:readbuf,delimiter_value:u64,delimiter_end:u64)
  v12:usize = int.cast(delimiter_end) {"mode":"wrap"}
  v13:u8 = buffer.load(delimiter_captured,v12)
  v14:u8 = const() {"value":44}
  v15:bool = compare.eq(v13,v14)
  branch v15 comma(delimiter_value,delimiter_end) hyphen(delimiter_value,delimiter_end,v13)
block comma(comma_value:u64,comma_end:u64)
  v16:u64 = const() {"value":1}
  v17:u64 = int.add.wrap(comma_end,v16)
  v18:u64 = const() {"value":2}
  jump pack(comma_value,v17,v18)
block hyphen(hyphen_value:u64,hyphen_end:u64,hyphen_character:u8)
  v19:u8 = const() {"value":45}
  v20:bool = compare.eq(hyphen_character,v19)
  v21:u64 = const() {"value":3}
  v22:u64 = const() {"value":1}
  v23:u64 = select(v20,v21,v22)
  jump pack(hyphen_value,hyphen_end,v23)
block ordinary(ordinary_value:u64,ordinary_end:u64)
  v24:u64 = const() {"value":1}
  jump pack(ordinary_value,ordinary_end,v24)
block pack(pack_value:u64,pack_end:u64,pack_status:u64)
  v25:u64 = const() {"value":32}
  v26:u64 = const() {"value":48}
  v27:u64 = int.shl.checked(pack_end,v25)
  v28:u64 = int.shl.checked(pack_status,v26)
  v29:u64 = bit.or(pack_value,v27)
  v30:u64 = bit.or(v29,v28)
  ret(v30)
end
fn cmdline_options_v1_get_range(captured:readbuf,upper_start:u64,nul:u64,output:mutbuf,slot:u64,lower:u64,remaining:u64) -> (u64) effects(read,write,trap) entry(start)
block start(captured:readbuf,upper_start:u64,nul:u64,output:mutbuf,slot:u64,lower:u64,remaining:u64)
  v0:u64 = call(captured,upper_start,nul) {"function":"cmdline_options_v1_number"}
  v1:u64 = const() {"value":4294967295}
  v2:u64 = bit.and(v0,v1)
  v3:u64 = call(lower,v2) {"function":"cmdline_options_v1_range_diff"}
  v4:u64 = const() {"value":2147483648}
  v5:bool = compare.ge(v3,v4)
  branch v5 finish(v3) capacity(output,slot,lower,remaining,v3)
block capacity(capacity_output:mutbuf,capacity_slot:u64,capacity_value:u64,capacity_remaining:u64,capacity_diff:u64)
  v6:bool = compare.lt(capacity_remaining,capacity_diff)
  v7:u64 = select(v6,capacity_remaining,capacity_diff)
  jump check(capacity_output,capacity_slot,capacity_value,v7,capacity_diff)
block check(check_output:mutbuf,check_slot:u64,check_value:u64,check_remaining:u64,check_diff:u64)
  v8:u64 = const() {"value":0}
  v9:bool = compare.gt(check_remaining,v8)
  branch v9 write(check_output,check_slot,check_value,check_remaining,check_diff) finish(check_diff)
block write(write_output:mutbuf,write_slot:u64,write_value:u64,write_remaining:u64,write_diff:u64)
  v10:u64 = const() {"value":4}
  v11:u64 = int.mul.wrap(write_slot,v10)
  v12:usize = int.cast(v11) {"mode":"wrap"}
  v13:usize = const() {"value":4}
  v14:u64 = call(write_output,v12,write_value,v13) {"function":"cmdline_options_v1_store"}
  v15:u64 = const() {"value":1}
  v16:u64 = int.add.wrap(write_slot,v15)
  v17:u64 = int.add.wrap(write_value,v15)
  v18:u64 = const() {"value":4294967295}
  v19:u64 = bit.and(v17,v18)
  v20:u64 = int.sub.wrap(write_remaining,v15)
  jump check(write_output,v16,v19,v20,write_diff)
block finish(finish_diff:u64)
  ret(finish_diff)
end
fn cmdline_options_v1_number(captured:readbuf,start_index:u64,nul:u64) -> (u64) effects(read,trap) entry(start)
block start(captured:readbuf,start_index:u64,nul:u64)
  v0:bool = compare.lt(start_index,nul)
  branch v0 sign(captured,start_index,nul) empty(start_index)
block sign(sign_captured:readbuf,sign_start_index:u64,sign_nul:u64)
  v1:usize = int.cast(sign_start_index) {"mode":"wrap"}
  v2:u8 = buffer.load(sign_captured,v1)
  v3:u8 = const() {"value":45}
  v4:bool = compare.eq(v2,v3)
  v5:u64 = const() {"value":1}
  v6:u64 = int.add.wrap(sign_start_index,v5)
  v7:u64 = select(v4,v6,sign_start_index)
  v8:u64 = call(sign_captured,v7,sign_nul) {"function":"cmdline_options_v1_radix"}
  jump digits(sign_captured,sign_nul,v7,v4,v8)
block digits(digits_captured:readbuf,digits_nul:u64,digits_begin:u64,digits_negative:bool,digits_radix:u64)
  v9:u64 = const() {"value":65535}
  v10:u64 = bit.and(digits_radix,v9)
  v11:u64 = const() {"value":16}
  v12:u64 = int.shr.checked(digits_radix,v11)
  v13:u64 = call(digits_captured,v10,v12,digits_nul) {"function":"cmdline_options_v1_integer_end"}
  v14:u64 = call(digits_captured,v10,v13,v12) {"function":"cmdline_options_v1_integer_value"}
  jump fold(digits_begin,digits_negative,v13,v14)
block fold(fold_begin:u64,fold_negative:bool,fold_end:u64,fold_magnitude:u64)
  v15:u64 = const() {"value":0}
  v16:u64 = int.sub.wrap(v15,fold_magnitude)
  v17:u64 = select(fold_negative,v16,fold_magnitude)
  v18:u64 = const() {"value":4294967295}
  v19:u64 = bit.and(v17,v18)
  v20:bool = compare.ne(fold_end,fold_begin)
  v21:u64 = const() {"value":1}
  v22:u64 = select(v20,v21,v15)
  jump pack(v19,fold_end,v22)
block empty(empty_index:u64)
  v23:u64 = const() {"value":0}
  jump pack(v23,empty_index,v23)
block pack(pack_value:u64,pack_end:u64,pack_found:u64)
  v24:u64 = const() {"value":32}
  v25:u64 = const() {"value":48}
  v26:u64 = int.shl.checked(pack_end,v24)
  v27:u64 = int.shl.checked(pack_found,v25)
  v28:u64 = bit.or(pack_value,v26)
  v29:u64 = bit.or(v28,v27)
  ret(v29)
end
fn cmdline_options_v1_range_diff(lower:u64,upper:u64) -> (u64) effects() entry(start)
block start(lower:u64,upper:u64)
  v0:u64 = const() {"value":2147483648}
  v1:u64 = const() {"value":4294967295}
  v2:u64 = int.add.wrap(lower,v0)
  v3:u64 = bit.and(v2,v1)
  v4:u64 = int.add.wrap(upper,v0)
  v5:u64 = bit.and(v4,v1)
  v6:bool = compare.ge(v5,v3)
  branch v6 ascending(v3,v5) descending(v3,v5)
block ascending(ascending_lower_bias:u64,ascending_upper_bias:u64)
  v7:u64 = int.sub.wrap(ascending_upper_bias,ascending_lower_bias)
  v8:u64 = const() {"value":2147483647}
  v9:bool = compare.gt(v7,v8)
  v10:u64 = select(v9,v8,v7)
  ret(v10)
block descending(descending_lower_bias:u64,descending_upper_bias:u64)
  v11:u64 = int.sub.wrap(descending_lower_bias,descending_upper_bias)
  v12:u64 = const() {"value":2147483648}
  v13:bool = compare.gt(v11,v12)
  v14:u64 = const() {"value":0}
  v15:u64 = int.sub.wrap(v14,v11)
  v16:u64 = const() {"value":4294967295}
  v17:u64 = bit.and(v15,v16)
  v18:u64 = select(v13,v16,v17)
  ret(v18)
end
fn cmdline_options_v1_first_nul(captured:readbuf) -> (u64) effects(read,trap) entry(start)
block start(captured:readbuf)
  v0:usize = buffer.len(captured)
  v1:usize = const() {"value":0}
  jump check(captured,v0,v1)
block check(check_captured:readbuf,check_length:usize,check_index:usize)
  v2:bool = compare.lt(check_index,check_length)
  branch v2 load(check_captured,check_length,check_index) absent()
block load(load_captured:readbuf,load_length:usize,load_index:usize)
  v3:u8 = buffer.load(load_captured,load_index)
  v4:u8 = const() {"value":0}
  v5:bool = compare.eq(v3,v4)
  branch v5 found(load_index) advance(load_captured,load_length,load_index)
block advance(advance_captured:readbuf,advance_length:usize,advance_index:usize)
  v6:usize = const() {"value":1}
  v7:usize = int.add.wrap(advance_index,v6)
  jump check(advance_captured,advance_length,v7)
block found(found_index:usize)
  v8:u64 = int.cast(found_index) {"mode":"wrap"}
  ret(v8)
block absent()
  v9:u64 = const() {"value":18446744073709551615}
  ret(v9)
end
fn cmdline_options_v1_digit(character:u64) -> (u64) effects() entry(start)
block start(character:u64)
  v0:u64 = const() {"value":48}
  v1:u64 = const() {"value":57}
  v2:bool = compare.ge(character,v0)
  v3:bool = compare.le(character,v1)
  v4:bool = bool.and(v2,v3)
  branch v4 decimal(character) alphabetic(character)
block decimal(decimal_character:u64)
  v5:u64 = const() {"value":48}
  v6:u64 = int.sub.wrap(decimal_character,v5)
  ret(v6)
block alphabetic(alphabetic_character:u64)
  v7:u64 = const() {"value":32}
  v8:u64 = bit.or(alphabetic_character,v7)
  v9:u64 = const() {"value":97}
  v10:u64 = const() {"value":102}
  v11:bool = compare.ge(v8,v9)
  v12:bool = compare.le(v8,v10)
  v13:bool = bool.and(v11,v12)
  branch v13 hexadecimal(v8) invalid()
block hexadecimal(hexadecimal_lower:u64)
  v14:u64 = const() {"value":87}
  v15:u64 = int.sub.wrap(hexadecimal_lower,v14)
  ret(v15)
block invalid()
  v16:u64 = const() {"value":18446744073709551615}
  ret(v16)
end
fn cmdline_options_v1_radix(captured:readbuf,begin:u64,nul:u64) -> (u64) effects(read,trap) entry(start)
block start(captured:readbuf,begin:u64,nul:u64)
  v0:bool = compare.lt(begin,nul)
  branch v0 first(captured,begin,nul) decimal(begin)
block first(first_captured:readbuf,first_begin:u64,first_nul:u64)
  v1:usize = int.cast(first_begin) {"mode":"wrap"}
  v2:u8 = buffer.load(first_captured,v1)
  v3:u8 = const() {"value":48}
  v4:bool = compare.eq(v2,v3)
  branch v4 second_limit(first_captured,first_begin,first_nul) decimal(first_begin)
block second_limit(second_limit_captured:readbuf,second_limit_begin:u64,second_limit_nul:u64)
  v5:u64 = const() {"value":1}
  v6:u64 = int.add.wrap(second_limit_begin,v5)
  v7:bool = compare.lt(v6,second_limit_nul)
  branch v7 second(second_limit_captured,second_limit_begin,second_limit_nul,v6) octal(second_limit_begin)
block second(second_captured:readbuf,second_begin:u64,second_nul:u64,second_index:u64)
  v8:usize = int.cast(second_index) {"mode":"wrap"}
  v9:u8 = buffer.load(second_captured,v8)
  v10:u64 = int.cast(v9) {"mode":"wrap"}
  v11:u64 = const() {"value":32}
  v12:u64 = bit.or(v10,v11)
  v13:u64 = const() {"value":120}
  v14:bool = compare.eq(v12,v13)
  branch v14 digit_limit(second_captured,second_begin,second_nul) octal(second_begin)
block digit_limit(digit_limit_captured:readbuf,digit_limit_begin:u64,digit_limit_nul:u64)
  v15:u64 = const() {"value":2}
  v16:u64 = int.add.wrap(digit_limit_begin,v15)
  v17:bool = compare.lt(v16,digit_limit_nul)
  branch v17 digit(digit_limit_captured,digit_limit_begin,v16) octal(digit_limit_begin)
block digit(digit_captured:readbuf,digit_begin:u64,digit_index:u64)
  v18:usize = int.cast(digit_index) {"mode":"wrap"}
  v19:u8 = buffer.load(digit_captured,v18)
  v20:u64 = int.cast(v19) {"mode":"wrap"}
  v21:u64 = call(v20) {"function":"cmdline_options_v1_digit"}
  v22:u64 = const() {"value":16}
  v23:bool = compare.lt(v21,v22)
  branch v23 hexadecimal(digit_index) octal(digit_begin)
block decimal(decimal_begin:u64)
  v24:u64 = const() {"value":655360}
  v25:u64 = bit.or(decimal_begin,v24)
  ret(v25)
block octal(octal_begin:u64)
  v26:u64 = const() {"value":524288}
  v27:u64 = bit.or(octal_begin,v26)
  ret(v27)
block hexadecimal(hexadecimal_begin:u64)
  v28:u64 = const() {"value":1048576}
  v29:u64 = bit.or(hexadecimal_begin,v28)
  ret(v29)
end
fn cmdline_options_v1_integer_end(captured:readbuf,begin:u64,base:u64,nul:u64) -> (u64) effects(read,trap) entry(start)
block start(captured:readbuf,begin:u64,base:u64,nul:u64)
  jump check(captured,begin,base,nul)
block check(check_captured:readbuf,check_index:u64,check_base:u64,check_nul:u64)
  v0:bool = compare.lt(check_index,check_nul)
  branch v0 load(check_captured,check_index,check_base,check_nul) finish(check_index)
block load(load_captured:readbuf,load_index:u64,load_base:u64,load_nul:u64)
  v1:usize = int.cast(load_index) {"mode":"wrap"}
  v2:u8 = buffer.load(load_captured,v1)
  v3:u64 = int.cast(v2) {"mode":"wrap"}
  v4:u64 = call(v3) {"function":"cmdline_options_v1_digit"}
  v5:bool = compare.lt(v4,load_base)
  branch v5 advance(load_captured,load_index,load_base,load_nul) finish(load_index)
block advance(advance_captured:readbuf,advance_index:u64,advance_base:u64,advance_nul:u64)
  v6:u64 = const() {"value":1}
  v7:u64 = int.add.wrap(advance_index,v6)
  jump check(advance_captured,v7,advance_base,advance_nul)
block finish(finish_index:u64)
  ret(finish_index)
end
fn cmdline_options_v1_integer_value(captured:readbuf,begin:u64,end:u64,base:u64) -> (u64) effects(read,trap) entry(start)
block start(captured:readbuf,begin:u64,end:u64,base:u64)
  v0:u64 = const() {"value":10}
  v1:u64 = const() {"value":8}
  v2:bool = compare.eq(base,v0)
  v3:bool = compare.eq(base,v1)
  v4:u64 = const() {"value":1844674407370955161}
  v5:u64 = const() {"value":2305843009213693951}
  v6:u64 = const() {"value":1152921504606846975}
  v7:u64 = const() {"value":5}
  v8:u64 = const() {"value":7}
  v9:u64 = const() {"value":15}
  v10:u64 = select(v3,v5,v6)
  v11:u64 = select(v2,v4,v10)
  v12:u64 = select(v3,v8,v9)
  v13:u64 = select(v2,v7,v12)
  v14:u64 = const() {"value":0}
  jump check(captured,begin,end,base,v11,v13,v14)
block check(check_captured:readbuf,check_index:u64,check_end:u64,check_base:u64,check_limit:u64,check_remainder:u64,check_accumulator:u64)
  v15:bool = compare.lt(check_index,check_end)
  branch v15 load(check_captured,check_index,check_end,check_base,check_limit,check_remainder,check_accumulator) finish(check_accumulator)
block load(load_captured:readbuf,load_index:u64,load_end:u64,load_base:u64,load_limit:u64,load_remainder:u64,load_accumulator:u64)
  v16:usize = int.cast(load_index) {"mode":"wrap"}
  v17:u8 = buffer.load(load_captured,v16)
  v18:u64 = int.cast(v17) {"mode":"wrap"}
  v19:u64 = call(v18) {"function":"cmdline_options_v1_digit"}
  v20:bool = compare.gt(load_accumulator,load_limit)
  v21:bool = compare.eq(load_accumulator,load_limit)
  v22:bool = compare.gt(v19,load_remainder)
  v23:bool = bool.and(v21,v22)
  v24:bool = bool.or(v20,v23)
  branch v24 saturated() advance(load_captured,load_index,load_end,load_base,load_limit,load_remainder,load_accumulator,v19)
block advance(advance_captured:readbuf,advance_index:u64,advance_end:u64,advance_base:u64,advance_limit:u64,advance_remainder:u64,advance_accumulator:u64,advance_digit:u64)
  v25:u64 = int.mul.wrap(advance_accumulator,advance_base)
  v26:u64 = int.add.wrap(v25,advance_digit)
  v27:u64 = const() {"value":1}
  v28:u64 = int.add.wrap(advance_index,v27)
  jump check(advance_captured,v28,advance_end,advance_base,advance_limit,advance_remainder,v26)
block finish(finish_accumulator:u64)
  ret(finish_accumulator)
block saturated()
  v29:u64 = const() {"value":18446744073709551615}
  ret(v29)
end
fn cmdline_options_v1_store(output:mutbuf,offset:usize,value:u64,count:usize) -> (u64) effects(write,trap) entry(start)
block start(output:mutbuf,offset:usize,value:u64,count:usize)
  v0:usize = const() {"value":0}
  jump check(output,offset,value,count,v0)
block check(check_output:mutbuf,check_offset:usize,check_value:u64,check_count:usize,check_index:usize)
  v1:bool = compare.lt(check_index,check_count)
  branch v1 write(check_output,check_offset,check_value,check_count,check_index) finish()
block write(write_output:mutbuf,write_offset:usize,write_value:u64,write_count:usize,write_index:usize)
  v2:u64 = int.cast(write_index) {"mode":"wrap"}
  v3:u64 = const() {"value":8}
  v4:u64 = int.mul.wrap(v2,v3)
  v5:u64 = int.shr.checked(write_value,v4)
  v6:u8 = int.cast(v5) {"mode":"wrap"}
  v7:usize = int.add.wrap(write_offset,write_index)
  _ = buffer.store(write_output,v7,v6)
  v8:usize = const() {"value":1}
  v9:usize = int.add.wrap(write_index,v8)
  jump check(write_output,write_offset,write_value,write_count,v9)
block finish()
  v10:u64 = const() {"value":0}
  ret(v10)
end
""".encode("ascii")

def require(condition,message):
 if not condition:raise ValueError(message)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def git_blob(raw):return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
def identity(path):
 raw=Path(path).read_bytes()
 return dict(path=str(Path(path).resolve()),bytes=len(raw),sha256=sha(raw),git_blob=git_blob(raw))
def canonical(value):return (json.dumps(value,indent=2,sort_keys=True)+"\n").encode("utf-8")
def unique_object(pairs):
 result={}
 for key,value in pairs:
  require(key not in result,"Duplicate attribute")
  result[key]=value
 return result
def function_region(text,name):
 start=text.index("fn "+name+"(")
 require(text.find("fn "+name+"(",start+1)<0,"Repeated function delimiter")
 end=text.index("\nend\n",start)+5
 return start,end,text[start:end]
def replace_function(text,name,before,after):
 start,end,body=function_region(text,name)
 require(before!=after and body.count(before)==1,"Mutation must alter exactly one unique site")
 return text[:start]+body.replace(before,after,1)+text[end:]
def template(variant="correct"):
 require(variant in VARIANTS,"Unknown complete source template")
 if variant=="correct":return CORRECT_SOURCE
 change=MUTATIONS[variant]
 return replace_function(CORRECT_SOURCE.decode("ascii"),change["function"],change["before"],change["after"]).encode("ascii")
def fixed_inputs():
 result=[]
 for row in ORIGINALS+DONORS+COMPILER_DOCUMENTS:
  local=ROOT/row["local_path"];raw=local.read_bytes()
  require(len(raw)==row["bytes"] and sha(raw)==row["sha256"] and git_blob(raw)==row["git_blob"],
          "Frozen input identity: "+row["local_path"])
  result.append(dict(local_path=row["local_path"],**identity(local)))
 for region in REGIONS:
  whole=(ROOT/region["source_local_path"]).read_bytes()
  raw=whole[region["byte_offset"]:region["byte_offset"]+region["bytes"]]
  require(len(whole)==region["source_bytes"] and sha(whole)==region["source_sha256"] and
          git_blob(whole)==region["source_git_blob"],"Complete region source identity")
  require(len(raw)==region["bytes"] and sha(raw)==region["sha256"],"Exact original function region identity")
 donor=SOURCE_PARENT.read_text("ascii")
 correct=CORRECT_SOURCE.decode("ascii")
 for item in INHERITED_HELPERS:
  _,_,old=function_region(donor,item["donor_function"])
  _,_,new=function_region(correct,item["function"])
  require(old.replace("cmdline_scalar_v1_","cmdline_options_v1_")==new,"Inherited helper changed beyond its namespace")
  require(len(old)==item["donor_bytes"] and sha(old.encode())==item["donor_sha256"],"Donor helper identity")
  require(len(new)==item["bytes"] and sha(new.encode())==item["sha256"],"Inherited helper identity")
 return result

def operands(text):
 if not text:return []
 values=text.split(",")
 require(all(re.fullmatch(IDENTIFIER,value) for value in values),"Invalid operand list")
 return values
def parameters(text):
 if not text:return []
 values=[]
 for item in text.split(","):
  match=re.fullmatch("("+IDENTIFIER+r"):(u64|usize|u8|bool|readbuf|mutbuf)",item)
  require(match is not None,"Invalid parameter")
  values.append(match.groups())
 require(len({name for name,_ in values})==len(values),"Duplicate parameter")
 return values
def parse_structure(raw):
 text=raw.decode("ascii");lines=text.splitlines()
 require(raw.endswith(b"\n") and all(lines),"Empty line or missing final LF")
 require(lines[:2]==["hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf",
                    "exports("+",".join(EXPORTS)+")"],"Profile or exports changed")
 functions=[];names=set();current=None;block=None
 numeric={"u64","usize","u8"}
 binary={"bit.and","bit.or","int.add.wrap","int.sub.wrap","int.mul.wrap","int.shl.checked","int.shr.checked"}
 compares={"compare.eq","compare.ne","compare.lt","compare.le","compare.gt","compare.ge"}
 for line in lines[2:]:
  match=re.fullmatch("fn ("+IDENTIFIER+r")\(([^()]*)\) -> \(u64\) effects\(([^()]*)\) entry\(start\)",line)
  if match:
   require(current is None,"Nested function")
   name,params,effects=match.groups();require(name not in names,"Duplicate function")
   effect_list=effects.split(",") if effects else []
   require(effect_list==[x for x in ("read","write","trap") if x in effect_list],"Invalid or repeated effects")
   names.add(name);current=dict(name=name,parameters=parameters(params),effects=effect_list,
    blocks={},definitions=set(),assignments=0,stores=0,terminators=0,edges=[],calls=[],loads=0)
   block=None;continue
  require(current is not None,"Line outside function")
  if line=="end":
   require(block is not None and block["terminator"] is not None,"Incomplete final block")
   require("start" in current["blocks"],"Missing entry")
   require(current["blocks"]["start"]["parameters"]==current["parameters"],"Entry parameters differ")
   functions.append(current);current=None;block=None;continue
  match=re.fullmatch("block ("+IDENTIFIER+r")\(([^()]*)\)",line)
  if match:
   require(block is None or block["terminator"] is not None,"Missing block terminator")
   name,params=match.groups();require(name not in current["blocks"],"Duplicate block")
   pairs=parameters(params)
   for value,kind in pairs:
    require(value not in current["definitions"],"Duplicate function-wide definition")
    current["definitions"].add(value)
   block=dict(name=name,parameters=pairs,locals=dict(pairs),statements=[],terminator=None)
   current["blocks"][name]=block;continue
  require(block is not None and block["terminator"] is None,"Statement outside open block")
  match=re.fullmatch(r"  ("+IDENTIFIER+r"):(u64|usize|u8|bool) = ([a-z][a-z0-9_.]*)\(([^()]*)\)(?: (\{.*\}))?",line)
  if match:
   name,kind,op,args,attrs=match.groups();args=operands(args)
   require(name not in current["definitions"],"Duplicate function-wide definition")
   require(all(value in block["locals"] for value in args),"Undefined block-local operand")
   types=[block["locals"][value] for value in args];attributes=json.loads(attrs,object_pairs_hook=unique_object) if attrs else {}
   if op=="const":
    limit={"u64":MASK64,"usize":MASK64,"u8":255}.get(kind)
    require(limit is not None and not args and set(attributes)=={"value"} and
            type(attributes["value"]) is int and 0<=attributes["value"]<=limit,"Invalid integer constant")
   elif op in binary:
    require(kind in numeric and types==[kind,kind] and not attributes,"Invalid integer operation")
   elif op in ("bool.and","bool.or"):
    require(kind=="bool" and types==["bool","bool"] and not attributes,"Invalid boolean operation")
   elif op=="select":
    require(kind in numeric|{"bool"} and types==["bool",kind,kind] and not attributes,"Invalid typed select")
   elif op in compares:
    require(kind=="bool" and len(types)==2 and types[0] in numeric and types[0]==types[1] and not attributes,"Invalid comparison")
   elif op=="int.cast":
    require(kind in numeric and len(types)==1 and types[0] in numeric and attributes=={"mode":"wrap"},"Invalid numeric cast")
   elif op=="buffer.len":
    require(kind=="usize" and len(types)==1 and types[0] in ("readbuf","mutbuf") and not attributes,"Invalid view length")
   elif op=="buffer.load":
    require(kind=="u8" and types==["readbuf","usize"] and not attributes and "read" in current["effects"],"Invalid readonly load")
    current["loads"]+=1
   elif op=="call":
    require(kind=="u64" and set(attributes)=={"function"} and type(attributes["function"]) is str,"Invalid internal call")
    current["calls"].append(dict(callee=attributes["function"],types=types,block=block["name"]))
   else:raise ValueError("Unsupported operation: "+op)
   block["statements"].append(dict(name=name,kind=kind,op=op,args=args,attrs=attributes))
   block["locals"][name]=kind;current["definitions"].add(name);current["assignments"]+=1
   continue
  match=re.fullmatch(r"  _ = buffer.store\(([^()]*)\)",line)
  if match:
   args=operands(match.group(1));require(all(value in block["locals"] for value in args),"Undefined store operand")
   require([block["locals"][value] for value in args]==["mutbuf","usize","u8"] and "write" in current["effects"],"Invalid mutable byte store")
   block["statements"].append(dict(name=None,kind=None,op="buffer.store",args=args,attrs={}))
   current["stores"]+=1;continue
  match=re.fullmatch(r"  ret\(("+IDENTIFIER+r")\)",line)
  if match:
   require(block["locals"].get(match.group(1))=="u64","Invalid return")
   block["terminator"]=("ret",match.group(1));current["terminators"]+=1;continue
  match=re.fullmatch(r"  jump ("+IDENTIFIER+r")\(([^()]*)\)",line)
  if match:
   target,args=match.groups();targets=[(target,operands(args))]
   terminator=("jump",target,operands(args))
  else:
   match=re.fullmatch(r"  branch ("+IDENTIFIER+r") ("+IDENTIFIER+r")\(([^()]*)\) ("+IDENTIFIER+r")\(([^()]*)\)",line)
   require(match is not None,"Malformed terminator")
   condition,left,la,right,ra=match.groups()
   require(block["locals"].get(condition)=="bool","Branch condition is not local bool")
   targets=[(left,operands(la)),(right,operands(ra))]
   terminator=("branch",condition,left,operands(la),right,operands(ra))
  for target,args in targets:
   require(all(value in block["locals"] for value in args),"Undefined edge operand")
   current["edges"].append(dict(source=block["name"],target=target,types=[block["locals"][value] for value in args]))
  block["terminator"]=terminator;current["terminators"]+=1
 require(current is None and functions,"Unclosed or missing function")
 by_name={fn["name"]:fn for fn in functions}
 require(set(by_name)==set(SIGNATURES),"Wrong complete function set")
 expected=SIGNATURES
 expected_effects=EFFECTS
 for fn in functions:
  require([kind for _,kind in fn["parameters"]]==expected[fn["name"]],"Wrong signature")
  require(fn["effects"]==expected_effects[fn["name"]],"Wrong function effects")
  for b in fn["blocks"].values():
   require(len(b["statements"])+1<=16,"More than16 operations including terminator")
   require(sum(2 if kind in ("readbuf","mutbuf") else 1 for _,kind in b["parameters"])<=16,"Block parameter word bound")
  for edge in fn["edges"]:
   require(edge["target"] in fn["blocks"],"Unknown block target")
   require(edge["types"]==[kind for _,kind in fn["blocks"][edge["target"]]["parameters"]],"Wrong edge arity or type")
  for call in fn["calls"]:
   require(call["callee"] in by_name,"External or unknown call")
   callee=by_name[call["callee"]]
   require(call["types"]==[kind for _,kind in callee["parameters"]],"Wrong call arity or type")
   require(set(callee["effects"])<=set(fn["effects"]),"Undeclared call effect")
  reached={"start"};pending=["start"]
  while pending:
   here=pending.pop()
   for edge in fn["edges"]:
    if edge["source"]==here and edge["target"] not in reached:
     reached.add(edge["target"]);pending.append(edge["target"])
  require(reached==set(fn["blocks"]),"Unreachable block")
 active=set();depths={}
 def depth(name):
  require(name not in active,"Recursive call")
  if name in depths:return depths[name]
  active.add(name);value=1+max((depth(row["callee"]) for row in by_name[name]["calls"]),default=0)
  active.remove(name);depths[name]=value;return value
 require(max(depth(name) for name in by_name)==5,"Changed maximum call depth")
 return by_name

def validate(raw):
 require(type(raw) is bytes,"Exact source bytes required")
 choices={template(name):name for name in VARIANTS}
 require(len(choices)==4,"Declared complete templates must be distinct")
 require(raw in choices,"Source differs from all four complete declared templates")
 tree=parse_structure(raw)
 rows=[dict(name=fn["name"],blocks=len(fn["blocks"]),assignment_operations=fn["assignments"],
            stores=fn["stores"],loads=fn["loads"],terminators=fn["terminators"],
            instructions=fn["assignments"]+fn["stores"]+fn["terminators"],
            definitions=len(fn["definitions"]),typed_edges=len(fn["edges"]),typed_internal_calls=len(fn["calls"]),
            maximum_block_instructions=max(len(b["statements"])+1 for b in fn["blocks"].values()),
            maximum_block_parameter_words=max(sum(2 if kind in ("readbuf","mutbuf") else 1
               for _,kind in b["parameters"]) for b in fn["blocks"].values()),
            callees=sorted({call["callee"] for call in fn["calls"]}),
            function_wide_definitions_unique=True,block_local_operands_typed=True)
       for fn in tree.values()]
 return dict(variant=choices[raw],functions=rows,complete_template_binding=True,
             all_CFG_instructions_and_edges_bound=True,general_unrestricted_HIA_verifier=False,
             external_imports=0,maximum_call_depth=5)
def generate(variant="correct"):
 fixed_inputs();raw=template(variant);validate(raw);return raw
MALFORMED_EDITS=json.loads("[[\"shape-bypass\",\"native_linux_get_options_v1\",\"  branch v8 bad_shape() capacity(captured,raw_nints,output,v1)\",\"  jump capacity(captured,raw_nints,output,v1)\",false],[\"capacity-bypass\",\"native_linux_get_options_v1\",\"  branch v17 bad_shape() quick_check(capacity_captured,v10,capacity_output)\",\"  jump quick_check(capacity_captured,v10,capacity_output)\",false],[\"missing-NUL-bypass\",\"native_linux_get_options_v1\",\"  branch v27 bad_shape() initialize(scan_captured,scan_nints,scan_output,v25)\",\"  jump initialize(scan_captured,scan_nints,scan_output,v25)\",false],[\"quick-path-input-load\",\"native_linux_get_options_v1\",\"  branch v22 quick(quick_check_output) scan(quick_check_captured,quick_check_nints,quick_check_output)\",\"  jump scan(quick_check_captured,quick_check_nints,quick_check_output)\",false],[\"input-output-maximum\",\"native_linux_get_options_v1\",\"  v2:usize = const() {\\\"value\\\":4096}\",\"  v2:usize = const() {\\\"value\\\":4097}\",false],[\"output-minimum\",\"native_linux_get_options_v1\",\"  v3:usize = const() {\\\"value\\\":4}\",\"  v3:usize = const() {\\\"value\\\":3}\",false],[\"raw-nints-high32\",\"native_linux_get_options_v1\",\"  v9:u64 = const() {\\\"value\\\":4294967295}\",\"  v9:u64 = const() {\\\"value\\\":18446744073709551615}\",false],[\"slot-byte-width\",\"native_linux_get_options_v1\",\"  v11:usize = const() {\\\"value\\\":2}\",\"  v11:usize = const() {\\\"value\\\":1}\",false],[\"count-only-loop-admission\",\"native_linux_get_options_v1\",\"  v33:bool = bool.or(v31,v32)\",\"  v33:bool = bool.and(v31,v32)\",false],[\"range-capacity-argument-binding\",\"native_linux_get_options_v1\",\"  v67:u64 = call(range_setup_captured,v66,range_setup_nul,range_setup_output,range_setup_slot,range_setup_value,v64) {\\\"function\\\":\\\"cmdline_options_v1_get_range\\\"}\",\"  v67:u64 = call(range_setup_captured,v66,range_setup_nul,range_setup_output,range_setup_slot,range_setup_value,range_setup_slot) {\\\"function\\\":\\\"cmdline_options_v1_get_range\\\"}\",false],[\"signed-counter-mask\",\"native_linux_get_options_v1\",\"  v85:u64 = const() {\\\"value\\\":4294967295}\",\"  v85:u64 = const() {\\\"value\\\":2147483647}\",false],[\"count-store-width\",\"native_linux_get_options_v1\",\"  v94:usize = const() {\\\"value\\\":4}\",\"  v94:usize = const() {\\\"value\\\":3}\",false],[\"directional-positive-clamp\",\"cmdline_options_v1_range_diff\",\"  v8:u64 = const() {\\\"value\\\":2147483647}\",\"  v8:u64 = const() {\\\"value\\\":2147483646}\",false],[\"directional-negative-overflow-bound\",\"cmdline_options_v1_range_diff\",\"  v12:u64 = const() {\\\"value\\\":2147483648}\",\"  v12:u64 = const() {\\\"value\\\":2147483647}\",false],[\"packed-cursor-position\",\"cmdline_options_v1_number\",\"  v24:u64 = const() {\\\"value\\\":32}\",\"  v24:u64 = const() {\\\"value\\\":31}\",false],[\"unsigned-saturation\",\"cmdline_options_v1_integer_value\",\"  v29:u64 = const() {\\\"value\\\":18446744073709551615}\",\"  v29:u64 = const() {\\\"value\\\":0}\",false],[\"hex-prefix-digit-guard\",\"cmdline_options_v1_radix\",\"  branch v23 hexadecimal(digit_index) octal(digit_begin)\",\"  jump hexadecimal(digit_index)\",false],[\"byte-store-shift\",\"cmdline_options_v1_store\",\"  v3:u64 = const() {\\\"value\\\":8}\",\"  v3:u64 = const() {\\\"value\\\":7}\",false],[\"duplicate-block-parameter\",\"cmdline_options_v1_first_nul\",\"block check(check_captured:readbuf,check_length:usize,check_index:usize)\",\"block check(check_captured:readbuf,check_length:usize,check_index:usize,check_index:usize)\",true],[\"function-SSA-collision\",\"native_linux_get_options_v1\",\"  v0:usize = buffer.len(captured)\",\"  captured:usize = buffer.len(captured)\",true],[\"comparison-result-type\",\"native_linux_get_options_v1\",\"  v4:bool = compare.gt(v0,v2)\",\"  v4:u64 = compare.gt(v0,v2)\",true],[\"edge-arity\",\"cmdline_options_v1_first_nul\",\"  jump check(captured,v0,v1)\",\"  jump check(captured,v0)\",true],[\"edge-undefined\",\"cmdline_options_v1_first_nul\",\"  jump check(captured,v0,v1)\",\"  jump check(captured,v0,absent_value)\",true],[\"edge-unknown-block\",\"cmdline_options_v1_first_nul\",\"  jump check(captured,v0,v1)\",\"  jump missing_block(captured,v0,v1)\",true],[\"unknown-callee\",\"cmdline_options_v1_radix\",\"  v21:u64 = call(v20) {\\\"function\\\":\\\"cmdline_options_v1_digit\\\"}\",\"  v21:u64 = call(v20) {\\\"function\\\":\\\"unknown_provider\\\"}\",true],[\"wrong-call-type\",\"cmdline_options_v1_radix\",\"  v21:u64 = call(v20) {\\\"function\\\":\\\"cmdline_options_v1_digit\\\"}\",\"  v21:u64 = call(v19) {\\\"function\\\":\\\"cmdline_options_v1_digit\\\"}\",true],[\"read-effect-removed\",\"cmdline_options_v1_first_nul\",\"effects(read,trap)\",\"effects(trap)\",true],[\"missing-terminator\",\"cmdline_options_v1_digit\",\"  ret(v6)\\nblock alphabetic\",\"block alphabetic\",true],[\"out-of-range-constant\",\"cmdline_options_v1_digit\",\"  v16:u64 = const() {\\\"value\\\":18446744073709551615}\",\"  v16:u64 = const() {\\\"value\\\":18446744073709551616}\",true],[\"duplicate-attribute\",\"cmdline_options_v1_first_nul\",\"  v1:usize = const() {\\\"value\\\":0}\",\"  v1:usize = const() {\\\"value\\\":0,\\\"value\\\":0}\",true],[\"recursive-call\",\"cmdline_options_v1_digit\",\"  v6:u64 = int.sub.wrap(decimal_character,v5)\",\"  v6:u64 = call(decimal_character) {\\\"function\\\":\\\"cmdline_options_v1_digit\\\"}\",true],[\"unreachable-block\",\"cmdline_options_v1_digit\",\"  ret(v16)\\nend\\n\",\"  ret(v16)\\nblock unused()\\n  v99:u64 = const() {\\\"value\\\":0}\\n  ret(v99)\\nend\\n\",true],[\"block-instruction-bound\",\"cmdline_options_v1_digit\",\"  ret(v6)\",\"  extra_0:u64 = const() {\\\"value\\\":0}\\n  extra_1:u64 = const() {\\\"value\\\":0}\\n  extra_2:u64 = const() {\\\"value\\\":0}\\n  extra_3:u64 = const() {\\\"value\\\":0}\\n  extra_4:u64 = const() {\\\"value\\\":0}\\n  extra_5:u64 = const() {\\\"value\\\":0}\\n  extra_6:u64 = const() {\\\"value\\\":0}\\n  extra_7:u64 = const() {\\\"value\\\":0}\\n  extra_8:u64 = const() {\\\"value\\\":0}\\n  extra_9:u64 = const() {\\\"value\\\":0}\\n  extra_10:u64 = const() {\\\"value\\\":0}\\n  extra_11:u64 = const() {\\\"value\\\":0}\\n  extra_12:u64 = const() {\\\"value\\\":0}\\n  extra_13:u64 = const() {\\\"value\\\":0}\\n  extra_14:u64 = const() {\\\"value\\\":0}\\n  extra_15:u64 = const() {\\\"value\\\":0}\\n  ret(v6)\",true]]")

def source_lock():
 fixed_inputs()
 return dict(schema="heptakernel.linux-cmdline-options-source-lock.v1",
  repository="gregkh/linux",commit=LINUX_COMMIT,stage="SOURCE_ONLY",
  entry_functions=["get_options"],private_functions=["get_option","get_range"],
  excluded_functions=["memparse","parse_option_str","next_arg"],
  files=ORIGINALS,typed_donors=DONORS,compiler_documentation=COMPILER_DOCUMENTS,
  private_HIA_helpers=INHERITED_HELPERS,
  prospective_whole_translation_units=["lib/cmdline.c","lib/kstrtox.c","lib/ctype.c"],
  prospective_compiled_regions=REGIONS,compiled_originals=[],compiled_regions=[],
  whole_vsprintf_translation_unit_compiled=False,
  region_policy="Retain complete vsprintf.c; any future C reference may compile only the four byte-exact declared function regions and must record actual -MD closure.",
  future_reference_compiler_profile=dict(model="LP64, int32, long64, two's-complement GCC",
    required_flags=["-fno-strict-overflow","-fwrapv"],fixed_Makefile="Makefile",
    signed_narrowing="Reduce to low32 and interpret signed; optional negation occurs on unsigned64 first.",
    signed_counter="Every original ordinary int expression wraps modulo2**32; comparisons use signed32.",
    checked_subtraction="Exact difference is checked independently; overflow clamps to -1 if upper<lower, else INT_MAX."),
  original_tests=["lib/tests/cmdline_kunit.c"],original_tests_executed=False,
  original_random_generator_executed=False,original_source_modifications=[],
  compiler_calls=0,native_calls=0,original_C_calls=0,guest_calls=0,
  source_only_scope="Ordinary stable disjoint owned buffers; no kernel command-line integration, usercopy, default runtime, guest or platform-stopped task.")
def contract(raw):
 fixed_inputs();checked=validate(raw)
 require(checked["variant"]=="correct","ABI only describes correct subject")
 counts={name:sum(row[name] for row in checked["functions"])
         for name in ("blocks","assignment_operations","stores","loads","terminators","instructions")}
 counts["functions"]=len(checked["functions"])
 return dict(schema="heptakernel.native-linux-cmdline-options-abi.v1",
  source=str(SOURCE.relative_to(ROOT)),source_sha256=sha(raw),source_counts=counts,
  profile="hepta.hia.program.disjoint.v1",
  exports={EXPORT:dict(parameters=[6,1,7],effects=14)},
  arguments={EXPORT:["captured:readbuf","raw_nints:u64","output:mutbuf"]},
  register_words={EXPORT:5},result="u64",external_imports=0,
  raw_nints="Preserve the complete rawu64 in all observations. The C int argument is S32(raw_nints & 0xffffffff).",
  capture=dict(minimum=0,maximum=4096,
    first_NUL_required="Only when nints==0 or nints>=2 after shape and capacity admission.",
    quick_paths="nints<0 or nints==1 never load input and permit input0 or missingNUL.",
    ignored_suffix="After the first NUL input suffix is never loaded; the entire input remains unchanged.",
    missing_NUL="On parsing paths return HIA_BAD_SHAPE after bounded readonly scan; output is untouched."),
  output=dict(minimum=4,maximum=4096,alignment="Byte address; little-endian int32 slots",
    multiple_of_four_required=False,positive_nints_capacity="nints<=floor(output_length/4)",
    quick_write="Write exactly zero to bytes0..3 and return offset0.",
    count_only="Only bytes0..3 may change; final count is the original signed32 bit pattern.",
    materialized="Slot0 is the final count. Preserve every actual attempted/range write, including values excluded from the count.",
    retained="Every byte not actually written, all unused complete slots and any trailing1..3 bytes retain their input value.",
    no_output_data_loads=True,byte_store_atomicity_not_claimed=True),
  returns=dict(normal="Relative stopping offset, not an errno; zero and partial results are normal.",
    refusal=HIA_BAD_SHAPE,normal_maximum=4095,refusal_collision=False),
  stable_disjoint_views_required=True,input_is_readonly=True,
  preconditions=["Every supplied view's entire length is actually owned/resident.",
    "Input remains stable across first-NUL, radix, digit-prefix and integer-value passes.",
    "Output is exclusively mutable and physically disjoint from input.",
    "No raw-pointer NULL parsing semantics, concurrent mutation, fault recovery, usercopy, physical-address access or ownership transfer is modeled."],
  admission_order=["Check input0..4096 and output4..4096 without data access.",
    "Project nints to signed32 and reject a positive value exceeding floor(output_length/4).",
    "For negative nints or1 write only slot0 zero and return0 without any input load.",
    "Otherwise scan the bounded first NUL; absence refuses without output access.",
    "Perform original option attempts, range writes, directional difference clamp and signed32 counter/guard arithmetic in source order.",
    "Write final count low32 to slot0 and return the exact stopping offset."],
  arithmetic=dict(unsigned_parser="Saturate magnitude to UINT64_MAX; negative sign uses unsigned64 negation before low32.",
    radix="Base0; valid0x hex prefix, leading0 octal, otherwise decimal; no whitespace or plus acceptance.",
    range_diff="Signed32 upper-lower checked in exact arithmetic; overflow => -1 descending or INT_MAX ascending.",
    counter="Signed32 i, i+=(range_nums-1), i++, INT_MAX-i and final i-1 wrap; do not reject negative final counts.",
    range_cursor="Skip only the separator before lookahead upper parsing; the upper token is consumed by the next ordinary iteration."),
  source_bounds=dict(maximum_call_depth=5,recursive_calls=0,maximum_input_load_index=4095,
    maximum_output_store_index=4095,maximum_first_NUL_scan_iterations=4096,
    maximum_output_slots=1024,maximum_total_range_values_stored=1023,
    conservative_input_load_bound=20*4096+32,
    conservative_output_byte_store_bound=4*(4096+1024+1),
    shape_refusal_data_loads=0,shape_refusal_data_stores=0,quick_path_input_data_loads=0,
    missing_NUL_output_stores=0,checked_shifts="2 for slot capacity,16 for radix,32/48 for packed scalar returns,0/8/16/24 for LE32 stores.",
    all_parsing_path_input_loads_at_or_before_first_NUL=True),
  source_binding=dict(complete_correct_template=True,complete_three_declared_variants=True,
    all_instructions_and_CFG_edges_bound=True,typed_CFG_and_calls=True,general_unrestricted_HIA_verifier=False),
  reference=dict(repository="gregkh/linux",commit=LINUX_COMMIT,lock=str(LOCK.relative_to(ROOT))),
  qualification_variants=list(VARIANTS[1:]),qualification_stage="SOURCE_ONLY",
  compiler_calls=0,native_calls=0,original_C_calls=0,guest_calls=0,
  default_runtime_adopted=False,machine_stack_measured=False,unchanged_native_stack_budget=65536,
  full_linux_acceptance="HOLD")
def structural_controls():
 raw=template();bad=[]
 def add(label,function,before,after,typed=False):
  changed=replace_function(raw.decode("ascii"),function,before,after).encode("ascii")
  require(changed!=raw,"Ineffective malformed-source control")
  bad.append((label,changed,typed))
 for label,function,before,after,typed in MALFORMED_EDITS:add(label,function,before,after,typed)
 combined=template(VARIANTS[1]).decode("ascii")
 change=MUTATIONS[VARIANTS[2]]
 combined=replace_function(combined,change["function"],change["before"],change["after"]).encode("ascii")
 bad.append(("combined-two-wrong-templates",combined,False))
 bad.extend([("missing-final-LF",raw[:-1],True),("extra-empty-line",raw+b"\n",True),("empty-source",b"",True)])
 result=[]
 for label,changed,typed in bad:
  try:validate(changed)
  except (ValueError,UnicodeError) as error:binding_error=str(error)
  else:raise ValueError("Changed source admitted: "+label)
  typed_error=None
  if typed:
   try:parse_structure(changed)
   except (ValueError,UnicodeError) as error:typed_error=str(error)
   else:raise ValueError("Typed malformed source admitted: "+label)
  result.append(dict(label=label,rejected=True,complete_binding_error=binding_error,
    independent_typed_parser_rejection_required=typed,typed_parser_error=typed_error,
    changed_sha256=sha(changed),changed_bytes=len(changed)))
 return result
def check():
 fixed_inputs();raw=generate()
 require(SOURCE.read_bytes()==raw,"Source differs from complete correct template")
 require(ABI.read_bytes()==canonical(contract(raw)),"ABI bytes differ")
 require(LOCK.read_bytes()==canonical(source_lock()),"Source lock bytes differ")
 variants={name:dict(sha256=sha(generate(name)),bytes=len(generate(name)),structural=validate(generate(name))) for name in VARIANTS}
 controls=structural_controls()
 return dict(schema="heptakernel.cmdline-options-author-source-check.v1",status="PASS_SOURCE_ONLY",
  source=identity(SOURCE),author=identity(__file__),abi=identity(ABI),source_lock=identity(LOCK),
  frozen_inputs=fixed_inputs(),variants=variants,controls=controls,
  malformed_source_rejections=len(controls),
  typed_parser_rejections=sum(c["independent_typed_parser_rejection_required"] for c in controls),
  compiler_calls=0,subject_library_loads=0,native_calls=0,original_C_calls=0,guest_calls=0,
  HIA_interpretation=False,machine_stack_not_yet_measured=True)
def main():
 parser=argparse.ArgumentParser(description=__doc__)
 mode=parser.add_mutually_exclusive_group(required=True)
 mode.add_argument("--write",action="store_true");mode.add_argument("--check",action="store_true")
 parser.add_argument("--report",type=Path);args=parser.parse_args()
 if args.write:
  raw=generate();outputs={SOURCE:raw,ABI:canonical(contract(raw)),LOCK:canonical(source_lock())}
  for path,value in outputs.items():
   path.parent.mkdir(parents=True,exist_ok=True)
   with path.open("xb") as stream:stream.write(value)
 report=check()
 if args.report:
  args.report.parent.mkdir(parents=True,exist_ok=True)
  with args.report.open("xb") as stream:stream.write(canonical(report))
 print(json.dumps(dict(status=report["status"],source=report["source"],functions=11,
  variants=len(report["variants"]),malformed_source_rejections=report["malformed_source_rejections"],
  typed_parser_rejections=report["typed_parser_rejections"],compiler_calls=0,native_calls=0),sort_keys=True))
if __name__=="__main__":main()
