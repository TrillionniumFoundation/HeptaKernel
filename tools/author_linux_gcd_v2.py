#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind original Linux C fallback qualification to the preserved GCD value profiles."""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/"src/linux_gcd_v1.hepta"
CONTRACT=ROOT/"compatibility/native-linux-gcd-v2-abi.json"
REFERENCE_LOCK=ROOT/"compatibility/native-linux-gcd-v2-linux-source-lock.json"
WIDTHS=(32,64)
EXPORTS={"native_linux_gcd"+str(width)+"_v1":dict(parameters=[1,1],effects=8) for width in WIDTHS}
PINS={'src/linux_gcd_v1.hepta': (6487, '0cc3571a4d6618efb7d39ee5e3bbaa39db27717b18a4a69040c22fab0974a442'), 'tools/author_linux_gcd_v1.py': (36719, '0a727639fb8fd515884f75b4518e9c893a4df8d33a68918b5fff42149050b84e'), 'tests/linux_gcd_v1_cases.py': (4017, '915a8397e67573370fe4cb23940c787eadbed34a5649b7c8934d8fdf7bdc4a23'), 'tests/linux_gcd_native_cases.py': (20132, '014d4c1efd222d02841af680a5886f9739b976cf752b7caae0256cdfe8f3bcbe'), 'tests/linux_gcd_v1_reference.py': (865, '3c359444c8919fed7bc3ed22d56f36635030ad47317cb3451cd0d2d80e2fb7c5'), 'tests/test_linux_gcd_v1.py': (52143, 'acb8f9b3dfd4de53b36684ffc30f48733d972e7f60627cc026dd728d85454dea'), 'tests/linux_gcd_v1_text.py': (15075, 'cc3fcc925575018b3050d97be4a972217a752ddadf7a1745f87539692219bb43')}
ABI=dict(
 schema="heptakernel.native-linux-gcd.v2",source="src/linux_gcd_v1.hepta",exports=EXPORTS,
 preserved_hia_source=dict(bytes=6487,sha256=PINS["src/linux_gcd_v1.hepta"][1]),
 linux_commit="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
 linux_source="tests/linux_reference/gcd_locked/lib/math/gcd.c",
 linux_source_lock="compatibility/native-linux-gcd-v2-linux-source-lock.json",
 profile="Original complete gcd fallback under LP64 and CONFIG_CPU_NO_EFFICIENT_FFS=1",
 public_physical_words={name:2 for name in EXPORTS},hia_parameter_types=["u64","u64"],hia_return_type="u64",
 c_profiles={"native_linux_gcd"+str(width)+"_v1":dict(symbol="oracle_gcd"+str(width),linux_symbol="gcd",
   parameter_types=["unsigned long","unsigned long"],result_type="unsigned long",actual_parameter_bits=[64,64],
   actual_result_bits=64,selected_value_bits=width,result_range=[0,(1<<width)-1]) for width in WIDTHS},
 scalar_normalization="Preserve both raw u64 HIA inputs. Before either LP64 C call, select low32 values for gcd32 or preserve full64 for gcd64. Both actual C functions retain unsigned-long64 arguments and return.",
 value="Unsigned greatest common divisor; normalized zero pairs return zero or the nonzero operand",
 oracle="Preserved independent Euclidean division/remainder oracle",
 native_ilp32_abi_executed=False,efficient_ffs_branch_executed=False,static_key_state_executed=False,
 result_is_errno=False,result_is_bool=False,memory_inputs=0,memory_outputs=0,retained_mutable_state=0,
 original_corpus="tests/linux_gcd_native_cases.py",original_case_rows=14880,
 original_case_rows_per_export=dict(zip(EXPORTS,(7216,7664))),original_case_labels_and_repeated_stimuli_preserved=True,
 original_scoped_returning_variants=32,additional_full_u64_return_variant=1,
 existing_hia_source_modified=False,existing_author_and_oracle_modified=False,
 historical_source_and_native_suites_reexecuted=False,default_runtime_integrated=False,full_linux_acceptance="HOLD")

def legacy():
 for name,expected in PINS.items():
  raw=(ROOT/name).read_bytes();assert (len(raw),hashlib.sha256(raw).hexdigest())==expected,name
 spec=importlib.util.spec_from_file_location("preserved_gcd_author",ROOT/"tools/author_linux_gcd_v1.py")
 module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module

def render():
 return legacy().render().decode("ascii")

def source_paths():
 module=legacy();paths={ROOT/name for name in module.source_paths()}|{ROOT/name for name in PINS}
 paths.update((Path(__file__).resolve(),CONTRACT,REFERENCE_LOCK,ROOT/"tests/linux_gcd_v2_cases.py"));return sorted(paths)

def check():
 original=legacy();result=original.check(ROOT)
 assert result["status"]=="SOURCE_BOUND" and SOURCE.read_bytes()==original.render()
 assert json.loads(CONTRACT.read_text())==ABI
 return dict(status="SOURCE_PASS",hia_functions=2,exports=2,public_physical_words={name:2 for name in EXPORTS},
   preserved_legacy_input_count=result["declared_inputs"],preserved_legacy_hia_source=True,native_ilp32_abi_executed=False,
   efficient_ffs_branch_executed=False,native_calls=0,compiler_calls=0,default_runtime_integrated=False,full_linux_acceptance="HOLD")

if __name__=="__main__":
 parser=argparse.ArgumentParser(description=__doc__);parser.add_argument("--write",action="store_true");args=parser.parse_args()
 if args.write:CONTRACT.write_text(json.dumps(ABI,sort_keys=True,indent=2)+"\n")
 print(json.dumps(check(),sort_keys=True))
