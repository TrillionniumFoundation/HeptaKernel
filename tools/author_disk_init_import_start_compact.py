#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive the compact import-start owner from its exact original source blocks."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('Import-start source derivation requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import compact_frames
FIXTURE = ROOT / 'tests/fixtures/disk_init_import_start_5ef5.hepta'
ORIGINAL_SHA256 = '236f13010af7d6520bb47746ac583873559882b6ec617776d54e4b8185ae9615'
EXPORT, HELPER = 'native_disk_init_import_start', 'import_start_prepare'
sha = lambda raw: hashlib.sha256(raw).hexdigest()


def derive(raw):
    assert sha(raw) == ORIGINAL_SHA256
    text = raw.decode()
    first = text.index('fn ' + EXPORT + '('); second = text.index('fn ' + HELPER + '(')
    header, original_main, original_helper = text[:first], text[first:second], text[second:]
    assert header.startswith('hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n')
    main_header, body = original_main.split('\n', 1)
    shape_at = body.index('block start('); prepare_at = body.index('block prepare(')
    importing_at = body.index('block importing('); invalid_at = body.index('block invalid()')
    original_shape = body[shape_at:prepare_at]
    original_prepare = body[prepare_at:importing_at]
    original_import_and_refusal = body[importing_at:invalid_at]
    assert body[invalid_at:].endswith('end\n')
    original_invalid = body[invalid_at:-len('end\n')]
    _, helper_body = original_helper.split('\n', 1)
    assert helper_body.endswith('end\n'); original_loan = helper_body[:-len('end\n')]
    entry = original_prepare.replace(
        'block prepare(prepare_disk:readbuf,prepare_control:mutbuf,prepare_state:mutbuf)',
        'block start(disk:readbuf,control:mutbuf,state:mutbuf)', 1)
    entry = entry.replace('call(prepare_control)', 'call(disk,control,state)', 1)
    entry = entry.replace('importing(prepare_disk,prepare_control,prepare_state)', 'importing(disk,control,state)', 1)
    assert all(name not in entry for name in ('prepare_disk','prepare_control','prepare_state'))
    shape = original_shape.replace('prepare(disk,control,state)', 'prepare(control)', 1)
    loan = original_loan.replace('block start(control:mutbuf)', 'block prepare(prepare_control:mutbuf)', 1)
    loan = loan.replace('borrow.mut_range(control,', 'borrow.mut_range(prepare_control,', 1)
    helper_header = main_header.replace('fn ' + EXPORT + '(', 'fn ' + HELPER + '(', 1)
    result = (header.replace('hepta.hia.program.disjoint.v1', 'hepta.hia.program.compact.v1', 1)
              + main_header + '\n' + entry + original_import_and_refusal + 'end\n'
              + helper_header + '\n' + shape + loan + original_invalid + 'end\n').encode()
    inverse_entry = entry.replace('block start(disk:readbuf,control:mutbuf,state:mutbuf)',
        'block prepare(prepare_disk:readbuf,prepare_control:mutbuf,prepare_state:mutbuf)', 1)
    inverse_entry = inverse_entry.replace('call(disk,control,state)', 'call(prepare_control)', 1)
    inverse_entry = inverse_entry.replace('importing(disk,control,state)', 'importing(prepare_disk,prepare_control,prepare_state)', 1)
    assert inverse_entry == original_prepare
    assert shape.replace('prepare(control)', 'prepare(disk,control,state)', 1) == original_shape
    assert loan.replace('block prepare(prepare_control:mutbuf)', 'block start(control:mutbuf)', 1).replace(
        'borrow.mut_range(prepare_control,', 'borrow.mut_range(control,', 1) == original_loan
    functions, exports = compact_frames.source_shapes(result)
    assert exports == [EXPORT] and len(functions) == 2
    assert functions[0]['variables'] == 14 and functions[0]['maximum_variable'] == 13
    return result


def verify(raw):
    original = FIXTURE.read_bytes()
    expected = derive(original)
    assert raw == expected
    functions, exports = compact_frames.source_shapes(raw)
    return dict(original_source_commit='5ef5eadcb69b38609e2066ecf2e33da772d1dc32',
        original_source_sha256=ORIGINAL_SHA256, original_fixture=str(FIXTURE.relative_to(ROOT)),
        source_sha256=sha(raw), functions=functions,
        exact_inverse_block_transformations=True, original_provider_sources_unchanged=True,
        original_shape_operations_preserved=True, original_import_and_refusal_block_bytes_preserved=True,
        original_prepare_loan_operations_preserved=True, new_program_profile_created=False)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    raw=derive(FIXTURE.read_bytes())
    args.output.parent.mkdir(parents=True,exist_ok=True)
    args.output.write_bytes(raw)
    print(json.dumps(verify(raw),sort_keys=True))


if __name__=='__main__':
    main()
