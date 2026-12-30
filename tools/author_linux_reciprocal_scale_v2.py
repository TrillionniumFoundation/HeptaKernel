#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind original-C qualification to the unchanged existing reciprocal-scale HIA."""
from __future__ import annotations
import argparse, hashlib, importlib.util, json
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/'src/linux_reciprocal_scale_v1.hepta'
CONTRACT=ROOT/'compatibility/native-linux-reciprocal-scale-v2-abi.json'
REFERENCE_LOCK=ROOT/'compatibility/native-linux-reciprocal-scale-v2-linux-source-lock.json'
EXPORTS={'native_linux_reciprocal_scale_v1':dict(parameters=[1,1],effects=8)}
PINS={
    'src/linux_reciprocal_scale_v1.hepta':(527,'05e254a49637f1eb7ac9e7182d61966a12040f3743bb66014935face63c9c14c'),
    'tools/author_linux_reciprocal_scale_v1.py':(21351,'2c41128463a1e89e802cc3fd912a6fa65b5b2e75313436a405bdd40a7fe3035b'),
    'tests/linux_reciprocal_scale_v1_cases.py':(3046,'8041f3a1f03b4e2ae9e34f16b9c124841ac5254f41cadd3dd41f1c99b2616343'),
    'tests/linux_reciprocal_scale_native_cases.py':(14439,'ba8a59cf7be456b2eaa6830a1717aa97eb09cbcaf6b53d9080068e212199c3bf'),
    'tests/linux_reciprocal_scale_v1_reference.py':(1460,'dfef72bbf6fc74896fe6a4b85820b3808a604453e96cc858d392ba85aa57dcff'),
}
ABI=dict(
    schema='heptakernel.native-linux-reciprocal-scale.v2',
    source='src/linux_reciprocal_scale_v1.hepta',exports=EXPORTS,
    preserved_hia_source=dict(bytes=527,sha256=PINS['src/linux_reciprocal_scale_v1.hepta'][1]),
    linux_commit='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d',
    linux_source='tests/linux_reference/int_sqrt_locked/include/linux/math.h',
    linux_source_lock='compatibility/native-linux-reciprocal-scale-v2-linux-source-lock.json',
    profile='Two raw u64 HIA scalar carriers and two actual unsigned32 original C parameters',
    public_physical_words=2,hia_return_type='u64',original_c_return_type='u32',
    scalar_normalization='Preserve both full raw u64 HIA arguments; convert each to unsigned low32 at the original C call boundary',
    value='floor((low32(left) * low32(right)) / 2^32)',
    maximum_exact_product=18446744065119617025,result_range=[0,4294967294],
    result_is_errno=False,result_is_bool=False,zero_endpoint_returns=0,
    memory_inputs=0,memory_outputs=0,retained_mutable_state=0,
    original_corpus='tests/linux_reciprocal_scale_native_cases.py',
    original_case_rows=8097,original_case_labels_and_repeated_stimuli_preserved=True,
    existing_hia_source_modified=False,existing_author_and_oracle_modified=False,
    default_runtime_integrated=False,full_linux_acceptance='HOLD',
)


def legacy():
    for name,expected in PINS.items():
        raw=(ROOT/name).read_bytes()
        assert (len(raw),hashlib.sha256(raw).hexdigest())==expected,name
    spec=importlib.util.spec_from_file_location('preserved_reciprocal_scale_author',ROOT/'tools/author_linux_reciprocal_scale_v1.py')
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module


def render():
    return legacy().render().decode()


def source_paths():
    module=legacy()
    paths={ROOT/name for name in module.source_paths()}|{ROOT/name for name in PINS}
    paths.update([Path(__file__).resolve(),CONTRACT,REFERENCE_LOCK,ROOT/'tests/linux_reciprocal_scale_v2_cases.py'])
    return sorted(paths)


def check():
    original=legacy();result=original.check(ROOT)
    assert result['status']=='SOURCE_BOUND'
    assert SOURCE.read_text()==original.render().decode()
    assert json.loads(CONTRACT.read_text())==ABI
    return dict(status='SOURCE_PASS',hia_functions=1,exports=1,public_physical_words={next(iter(EXPORTS)):2},
                preserved_legacy_input_count=result['declared_inputs'],preserved_legacy_hia_source=True,
                native_calls=0,compiler_calls=0,default_runtime_integrated=False,full_linux_acceptance='HOLD')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--write',action='store_true');args=parser.parse_args()
    if args.write:
        CONTRACT.write_text(json.dumps(ABI,sort_keys=True,indent=2)+'\n')
    print(json.dumps(check(),sort_keys=True))
