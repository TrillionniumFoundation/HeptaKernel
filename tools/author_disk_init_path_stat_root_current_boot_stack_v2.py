#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive the current103 boot-control argv-array consumer without changing gates."""
from pathlib import Path
import argparse,hashlib,json,sys
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import disk_init_getcwd_owned_selection_support as strict
ORIGINAL=ROOT/'tests/test_disk_init_path_stat_root_current_boot_stack.py'
SOURCE=ROOT/'tests/test_disk_init_path_stat_root_current_boot_stack_v2.py'
ORIGINAL_BYTES=17480
ORIGINAL_SHA256='0005195c3cc122fc26e5a652890cf20001955e2eecaaebf0e2ecd7ad7101bf8d'
NEW_FILES=(
 'tools/author_disk_init_path_stat_root_current_boot_stack_v2.py',
 'tests/test_disk_init_path_stat_root_current_boot_stack_v2.py',
 'tests/test_disk_init_path_stat_root_current_boot_stack_v2_support.py',
 'tools/disk_init_path_stat_root_current_boot_stack_v2.mk',
 'docs/disk-init-path-stat-root-current-boot-stack-v2.md')
CHANGES=json.loads("[[\"import test_disk_init_boot_stack as original\\n\",\"import test_disk_init_boot_stack as original\\nimport author_disk_init_path_stat_root_current_boot_stack_v2 as revision\\n\"],[\"read_json,identity,read_receipt=common.read_json,common.file_identity,common.read_receipt\\n\",\"read_json,identity,read_receipt=common.read_json,common.file_identity,common.read_receipt\\nread_argv=revision.read_argv\\n\"],[\"SCHEMA='heptakernel.path-stat-root-current-boot-stack-controls.v1'\",\"SCHEMA='heptakernel.path-stat-root-current-boot-stack-controls.v2'\"],[\"REPLAY_SCHEMA='heptakernel.path-stat-root-current-boot-stack-replay.v1'\",\"REPLAY_SCHEMA='heptakernel.path-stat-root-current-boot-stack-replay.v2'\"],[\"TEST=ROOT/'tests/test_disk_init_path_stat_root_current_boot_stack_support.py'\",\"TEST=ROOT/'tests/test_disk_init_path_stat_root_current_boot_stack_v2_support.py'\"],[\"def check_original():\\n    raw=ORIGINAL.read_bytes()\",\"def check_original():\\n    revision.check()\\n    raw=ORIGINAL.read_bytes()\"],[\"    for path in (Path(__file__).resolve(),TEST,ORIGINAL):\",\"    for path in (Path(__file__).resolve(),TEST,ORIGINAL,*revision.source_paths()):\"],[\"            raw=json.dumps(normal(read_json(raw)),sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()\",\"            value=read_argv(raw) if name.endswith('/command.json') else read_json(raw)\\n            raw=json.dumps(normal(value),sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()\"],[\"            argv=read_json((output/'controls'/name).read_bytes())\",\"            argv=read_argv((output/'controls'/name).read_bytes())\"]]")
def require(ok,message):
    if not ok:raise ValueError(message)
def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def read_argv(raw):
    # Preserve the original duplicate-key and nonfinite-number rejection.
    # Report objects continue to use the unchanged object-only decoder.
    value=json.loads(raw,object_pairs_hook=strict._pairs,parse_constant=strict._invalid_constant)
    require(type(value) is list and len(value)==5 and all(type(item) is str for item in value),
            'Expected exactly five string assembler argv entries')
    return value
def generate(raw):
    require(len(raw)==ORIGINAL_BYTES and hashlib.sha256(raw).hexdigest()==ORIGINAL_SHA256,
            'Complete original current103 boot consumer differs')
    text=raw.decode()
    for old,new in CHANGES:
        require(text.count(old)==1,'Derivation replacement is not unique: '+old[:80])
        text=text.replace(old,new)
    restored=text
    for old,new in reversed(CHANGES):
        require(restored.count(new)==1,'Inverse replacement is not unique')
        restored=restored.replace(new,old)
    require(restored.encode()==raw,'Complete original consumer is not recovered')
    return text.encode()
def source_paths():
    return {ORIGINAL,Path(strict.__file__).resolve(),*(ROOT/name for name in NEW_FILES)}
def check():
    expected=generate(ORIGINAL.read_bytes())
    require(SOURCE.read_bytes()==expected,'Current103 boot v2 derivation differs')
    return dict(schema='heptakernel.current103-boot-argv-derivation.v2',status='PASS',
        original=identity(ORIGINAL),generated=identity(SOURCE),replacements=len(CHANGES),
        complete_inverse=True,original_control_source_changed=False,
        source_inputs={str(p.relative_to(ROOT)):identity(p) for p in sorted(source_paths())})
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    group=parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--check',action='store_true');group.add_argument('--write',action='store_true')
    args=parser.parse_args()
    if args.write:
        require(not SOURCE.exists(),'Refusing to overwrite the versioned consumer')
        SOURCE.write_bytes(generate(ORIGINAL.read_bytes()))
    print(json.dumps(check(),sort_keys=True))
if __name__=='__main__':main()
