#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive typed current103 patch-array consumers with complete inverse checks."""
from pathlib import Path
import argparse,ast,hashlib,json,re,sys
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import disk_init_getcwd_owned_selection_support as strict
ORIGINAL=ROOT/'tests/test_disk_init_path_stat_root_current_stack_controls.py'
COMPARISON=ROOT/'tests/test_disk_init_path_stat_root_current_boot_stack.py'
SOURCE=ROOT/'tests/test_disk_init_path_stat_root_current_stack_controls_v2.py'
ORIGINAL_BYTES=15867
ORIGINAL_SHA256='c2c0ae00e451a5c3a7932cfce47120c91b5316ecb75d0b8ea7581da6920695b4'
COMPARISON_BYTES=17480
COMPARISON_SHA256='0005195c3cc122fc26e5a652890cf20001955e2eecaaebf0e2ecd7ad7101bf8d'
NEW_FILES=(
 'tools/author_disk_init_path_stat_root_current_stack_controls_v2.py',
 'tests/test_disk_init_path_stat_root_current_stack_controls_v2.py',
 'tests/test_disk_init_path_stat_root_current_stack_controls_v2_support.py',
 'tools/disk_init_path_stat_root_current_stack_controls_v2.mk',
 'docs/disk-init-path-stat-root-current-stack-controls-v2.md')
CANONICAL=json.loads("\"def canonical_artifacts(directory):\\n    \\\"\\\"\\\"Normalize only output paths and their checked JSON receipt dependencies.\\n\\n    Every binary byte and JSON value is retained. External inputs stay verbatim.\\n    Internal receipt hashes are checked against the original file bytes first.\\n    \\\"\\\"\\\"\\n    directory=Path(directory).resolve();records=artifact_records(directory)\\n    cache={};active=set()\\n    def normal_string(value):\\n        prefix=str(directory)+'/'\\n        if value==str(directory):return '$CONTROL_ROOT'\\n        return '$CONTROL_ROOT/'+value[len(prefix):] if value.startswith(prefix) else value\\n    def normal(value):\\n        if isinstance(value,str):return normal_string(value)\\n        if isinstance(value,list):return [normal(item) for item in value]\\n        if isinstance(value,dict):\\n            result={normal_string(key):normal(item) for key,item in value.items()}\\n            require(len(result)==len(value),'Normalized JSON keys collide')\\n            if {'path','bytes','sha256'}<=set(value) and isinstance(value['path'],str):\\n                path=Path(value['path'])\\n                if path.is_absolute() and path.resolve().is_relative_to(directory):\\n                    require(str(path)==str(path.resolve()) and not path.is_symlink(),\\n                            'Noncanonical internal artifact reference')\\n                    name=str(path.relative_to(directory));require(name in records,'Unlisted internal artifact')\\n                    before=path.read_bytes()\\n                    require(type(value['bytes']) is int and value['bytes']==len(before) and\\n                            value['sha256']==sha(before),'Stale internal artifact receipt')\\n                    data=canonical(name)\\n                    result.update(path='$CONTROL_ROOT/'+name,bytes=len(data),sha256=sha(data))\\n            return result\\n        require(value is None or type(value) in (bool,int,float),'Unsupported JSON value')\\n        return value\\n    def canonical(name):\\n        if name in cache:return cache[name]\\n        require(name not in active,'Recursive artifact receipt')\\n        active.add(name);path=directory/name;raw=path.read_bytes()\\n        require(identity(path)==records[name],'Control artifact changed while normalizing')\\n        if path.suffix=='.json':\\n            raw=json.dumps(normal(read_json(raw)),sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()\\n        cache[name]=raw;active.remove(name);return raw\\n    result={name:dict(bytes=len(data),sha256=sha(data))\\n            for name in records for data in (canonical(name),)}\\n    require(artifact_records(directory)==records,'Control artifacts changed during comparison')\\n    return result\"")
CHANGES=json.loads("[[\"import author_disk_init_path_stat_root_current_controls as author\\n\",\"import author_disk_init_path_stat_root_current_controls as author\\nimport author_disk_init_path_stat_root_current_stack_controls_v2 as revision\\n\"],[\"SCHEMA='heptakernel.path-stat-root-current-stack-controls.v1'\",\"SCHEMA='heptakernel.path-stat-root-current-stack-controls.v2'\"],[\"REPLAY_SCHEMA='heptakernel.path-stat-root-current-stack-controls-replay.v1'\",\"REPLAY_SCHEMA='heptakernel.path-stat-root-current-stack-controls-replay.v2'\"],[\"TEST=ROOT/'tests/test_disk_init_path_stat_root_current_stack_controls_support.py'\",\"TEST=ROOT/'tests/test_disk_init_path_stat_root_current_stack_controls_v2_support.py'\"],[\"    author.check()\\n    return value\",\"    author.check()\\n    revision.check()\\n    return value\"],[\"    paths={Path(__file__).resolve(),TEST,Path(comparison.__file__).resolve(),*author.source_paths()}\",\"    paths={Path(__file__).resolve(),TEST,Path(comparison.__file__).resolve(),\\n           *author.source_paths(),*revision.source_paths()}\"],[\"_canonical_globals=dict(comparison.canonical_artifacts.__globals__)\\n_canonical_globals['artifact_records']=artifact_records\\ncanonical_artifacts=FunctionType(comparison.canonical_artifacts.__code__,_canonical_globals,\\n                                comparison.canonical_artifacts.__name__)\",\"def canonical_artifacts(directory):\\n    \\\"\\\"\\\"Normalize only output paths and their checked JSON receipt dependencies.\\n\\n    Every binary byte and JSON value is retained. External inputs stay verbatim.\\n    Internal receipt hashes are checked against the original file bytes first.\\n    \\\"\\\"\\\"\\n    directory=Path(directory).resolve();records=artifact_records(directory)\\n    cache={};active=set()\\n    def normal_string(value):\\n        prefix=str(directory)+'/'\\n        if value==str(directory):return '$CONTROL_ROOT'\\n        return '$CONTROL_ROOT/'+value[len(prefix):] if value.startswith(prefix) else value\\n    def normal(value):\\n        if isinstance(value,str):return normal_string(value)\\n        if isinstance(value,list):return [normal(item) for item in value]\\n        if isinstance(value,dict):\\n            result={normal_string(key):normal(item) for key,item in value.items()}\\n            require(len(result)==len(value),'Normalized JSON keys collide')\\n            if {'path','bytes','sha256'}<=set(value) and isinstance(value['path'],str):\\n                path=Path(value['path'])\\n                if path.is_absolute() and path.resolve().is_relative_to(directory):\\n                    require(str(path)==str(path.resolve()) and not path.is_symlink(),\\n                            'Noncanonical internal artifact reference')\\n                    name=str(path.relative_to(directory));require(name in records,'Unlisted internal artifact')\\n                    before=path.read_bytes()\\n                    require(type(value['bytes']) is int and value['bytes']==len(before) and\\n                            value['sha256']==sha(before),'Stale internal artifact receipt')\\n                    data=canonical(name)\\n                    result.update(path='$CONTROL_ROOT/'+name,bytes=len(data),sha256=sha(data))\\n            return result\\n        require(value is None or type(value) in (bool,int,float),'Unsupported JSON value')\\n        return value\\n    def canonical(name):\\n        if name in cache:return cache[name]\\n        require(name not in active,'Recursive artifact receipt')\\n        active.add(name);path=directory/name;raw=path.read_bytes()\\n        require(identity(path)==records[name],'Control artifact changed while normalizing')\\n        if path.suffix=='.json':\\n            value=revision.read_artifact_json(name,raw)\\n            raw=json.dumps(normal(value),sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()\\n        cache[name]=raw;active.remove(name);return raw\\n    result={name:dict(bytes=len(data),sha256=sha(data))\\n            for name in records for data in (canonical(name),)}\\n    require(artifact_records(directory)==records,'Control artifacts changed during comparison')\\n    return result\"]]")
def require(ok,message):
    if not ok:raise ValueError(message)
def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def read_artifact_json(name,raw):
    """Read only the two established array formats as arrays; reports stay objects."""
    if name.endswith('/patches.json'):
        kind='patches'
    elif name.endswith('/program-header-changes.json'):
        kind='program-header'
    else:
        return strict._read_json(raw)
    value=json.loads(raw,object_pairs_hook=strict._pairs,parse_constant=strict._invalid_constant)
    require(type(value) is list,'Expected an array for '+kind+' artifacts')
    for row in value:
        require(type(row) is dict,'Expected an object in '+kind+' array')
        if kind=='patches':
            require(set(row)=={'address','before','after'},'Unexpected patch record keys')
            require(type(row['address']) is int and 0<=row['address']<2**64,'Invalid patch address')
            before,after=row['before'],row['after']
            require(type(before) is str and type(after) is str and len(before)==len(after) and
                    len(before)>0 and len(before)%2==0 and
                    re.fullmatch('[0-9a-f]+',before) is not None and
                    re.fullmatch('[0-9a-f]+',after) is not None,'Invalid equal-length patch byte strings')
        else:
            require(set(row)=={'image','file_offset','before','after'},'Unexpected program-header record keys')
            require(row['image'] in ('linked','image'),'Invalid program-header image')
            require(type(row['file_offset']) is int and row['file_offset']>=0,'Invalid program-header file offset')
            require(all(type(row[k]) is int and 0<=row[k]<2**32 for k in ('before','after')),
                    'Invalid program-header flag values')
    return value
def check_comparison():
    raw=COMPARISON.read_bytes()
    require(len(raw)==COMPARISON_BYTES and hashlib.sha256(raw).hexdigest()==COMPARISON_SHA256,
            'Complete original canonical-artifact consumer differs')
    text=raw.decode();nodes=[n for n in ast.parse(text).body if isinstance(n,ast.FunctionDef) and n.name=='canonical_artifacts']
    require(len(nodes)==1 and ast.get_source_segment(text,nodes[0])==CANONICAL,
            'Complete original canonical function differs')
    return identity(COMPARISON)
def generate(raw):
    check_comparison()
    require(len(raw)==ORIGINAL_BYTES and hashlib.sha256(raw).hexdigest()==ORIGINAL_SHA256,
            'Complete original current103 stack consumer differs')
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
    return {ORIGINAL,COMPARISON,Path(strict.__file__).resolve(),*(ROOT/name for name in NEW_FILES)}
def check():
    expected=generate(ORIGINAL.read_bytes())
    require(SOURCE.read_bytes()==expected,'Current103 stack v2 derivation differs')
    return dict(schema='heptakernel.current103-stack-artifact-derivation.v2',status='PASS',
        original=identity(ORIGINAL),comparison=identity(COMPARISON),generated=identity(SOURCE),
        replacements=len(CHANGES),complete_inverse=True,canonical_decoder_changes=1,
        original_control_sources_changed=False,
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
