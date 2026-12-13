#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind the exact existing RWF owner and positional RAM body as ordinary roots."""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import sys
import build_hia_vfs_linked_io as compiler
import build_hia_vfs_preadv2 as retained
import bootstrap_hia_link_views as views
from hia_link_views_support import abi_records

ROOT = Path(__file__).resolve().parents[1]
NAMES = ('owner', 'ram')
EXPORTS = ('open_owner_rwf', 'ram_file_positional')
sha = lambda raw: hashlib.sha256(raw).hexdigest()


def identity(path):
    path = Path(path).resolve();raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))


def source_paths():
    paths = {Path(__file__).resolve(), Path(retained.__file__).resolve(),
             Path(compiler.__file__).resolve(), views.LOCK_PATH,
             ROOT/'src/vfs_open_owner.hepta', ROOT/'docs/patches/native-vfs-preadv2-owner.patch',
             Path(sys.modules[abi_records.__module__].__file__).resolve(),
             Path(sys.modules[compiler.elf.__module__].__file__).resolve()}
    paths.update(path for path, _ in retained.PROVIDERS.values())
    paths.update(views.input_paths())
    for group in ('preadv_locked', 'preadv2_locked'):
        paths.update(p for p in (ROOT/'tests/linux_reference'/group).rglob('*') if p.is_file())
    return sorted(paths)


def sources():
    original_binding = retained.provider_binding()
    transformed = {}
    for name in NAMES:
        path, original_symbol = retained.PROVIDERS[name]
        export = retained.PROVIDER_EXPORTS[name]
        transformed[name] = compiler.provider_source(path.read_bytes(), original_symbol,
                                                      export[len(original_symbol):])
    return transformed, {name:original_binding[name] for name in NAMES}


def build(output, args):
    output = Path(output).resolve();output.mkdir(parents=True, exist_ok=False)
    directory=Path(args.views_compiler_dir).resolve();emitter=directory/'compiler-rebuilt-2'
    qualification=views.validate_compiler(directory);lock=views.load_lock()
    assert sha(emitter.read_bytes()) == lock['compiler_sha256']
    transformed, binding = sources()
    report = dict(schema='heptakernel.disk-init-rwf-providers.v1', status='FAIL',
                  output=str(output), source_binding=binding, compiler=identity(emitter),
                  compiler_qualification=qualification,
                  python=identity(Path(sys.executable).resolve()),
                  source_inputs={str(p):identity(p) for p in source_paths()},
                  runtime_qualified=False, actual_host_executions=0, full_linux_acceptance='HOLD')
    try:
        report['objects'] = {name:compiler.compile_twice(emitter, output, name, transformed[name])
                             for name in NAMES}
        report.update(status='COMPILED',
            object_paths=[report['objects'][name]['path'] for name in NAMES],
            object_sha256=[report['objects'][name]['object_sha256'] for name in NAMES],
            exports=list(EXPORTS), original_provider_bodies_unchanged=True,
            compile_outputs={p.name:identity(p) for p in sorted(output.iterdir()) if p.is_file()})
        for name, row in report['source_inputs'].items():
            path=Path(name);target=output/'inputs'/path.relative_to(ROOT)
            target.parent.mkdir(parents=True,exist_ok=True);raw=path.read_bytes()
            assert sha(raw)==row['sha256'];target.write_bytes(raw)
        verify(report)
        report['every_source_tool_and_object_reread'] = True
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:
        (output/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    return report


def verify(report):
    assert report['schema']=='heptakernel.disk-init-rwf-providers.v1' and report['status']=='COMPILED'
    transformed, binding=sources();assert report['source_binding']==binding
    assert report['source_inputs']=={str(p):identity(p) for p in source_paths()}
    for name,row in report['source_inputs'].items():
        assert sha((Path(report['output'])/'inputs'/Path(name).relative_to(ROOT)).read_bytes())==row['sha256']
    assert identity(report['compiler']['path'])==report['compiler']
    assert identity(report['python']['path'])==report['python']
    lock=views.load_lock()
    assert report['compiler_qualification']==views.validate_compiler(Path(report['compiler']['path']).parent)
    assert report['compiler']['sha256']==lock['compiler_sha256']
    assert report['object_paths']==[report['objects'][n]['path'] for n in NAMES]
    assert report['object_sha256']==[report['objects'][n]['object_sha256'] for n in NAMES]
    for name,export in zip(NAMES,EXPORTS,strict=True):
        item=report['objects'][name];raw=Path(item['path']).read_bytes()
        assert sha(raw)==item['object_sha256'] and item['compiler_sha256']==lock['compiler_sha256']
        assert item['source_sha256']==sha(transformed[name])
        assert (Path(report['output'])/(name+'.hepta')).read_bytes()==transformed[name]
        records=abi_records(Path(item['path']));assert item['abi']==records and len(records)==1
        record=records[0]
        assert (record['kind'],record['contract'],record['name'],record['parameters'],record['result'],record['effects'])==(2,1,export,[6,7,7],3,14)
        parsed=compiler.elf(raw);assert parsed['sections']['.rela.text']['size']==0
        text=parsed['sections']['.text']['data']
        assert (len(text),sha(text))==(item['text_bytes'],item['text_sha256'])
        assert item['empty_PATH_identical_compiles']==2
        for index in range(2):
            assert (Path(report['output'])/f'{name}.compile-{index}.stdout').read_bytes()==raw
    for row in report['compile_outputs'].values():assert identity(row['path'])==row
    assert report['exports']==list(EXPORTS) and report['original_provider_bodies_unchanged']
    assert not report['runtime_qualified'] and report['actual_host_executions']==0
    assert report['full_linux_acceptance']=='HOLD'
    return report
