#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Fresh compile and exact User-view metadata for the single dispatcher."""
from __future__ import annotations
from pathlib import Path
import json, subprocess, sys
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import author_ext2_dir_whole_call_dispatch_v1 as author
import ext2_dir_whole_call_build_support as original
import userviews_contract as contract
SOURCE,ABI=author.SOURCE,author.ABI
IMPORTS={**original.IMPORTS,
    'native_ext2_dir_owned_probe':([6,7,7],1,14,1),
    'native_ext2_dir_owned_replay':([6,7,7],1,14,1)}
EXPORTS={author.EXPORTS[0]:([6,7,7],1,30,0)}
identity,write_json,sha=original.identity,original.write_json,original.sha

def source_paths():
    return sorted(set(original.source_paths())|{SOURCE,ABI,Path(__file__).resolve(),
        Path(author.__file__).resolve()})

def source_binding():
    raw,abi=author.author()
    assert SOURCE.read_bytes()==raw and json.loads(ABI.read_bytes())==abi
    assert abi['profile']==contract.PROFILE and abi['context']['bytes']==123040
    assert abi['context']['raw']==dict(bytes=160,offset=122880)
    assert abi['exports']==list(EXPORTS) and abi['effects']==30 and abi['register_words']==6
    assert abi['imports']==list(IMPORTS) and abi['metadata_records']==6 and abi['external_call_sites']==5
    assert abi['maximum_probe_calls']==1024 and len(abi['retained_complete_functions'])==44
    return dict(source=identity(SOURCE),abi=identity(ABI),contract=abi,
        expected_metadata_records=6,expected_external_relocations=5)

def inspect_object(raw):
    result=contract.inspect_object(raw,imports=IMPORTS,exports=EXPORTS)
    assert len(result['records'])==6 and len(result['relocations'])==5
    assert {r['target'] for r in result['relocations']}==set(IMPORTS)
    return result

def compile_source(output,compiler):
    """Two actual compiler processes; retained compiler bytes are bound twice."""
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    compiler=Path(compiler).resolve();source=SOURCE.read_bytes()
    (output/'source.hepta').write_bytes(source)
    receipt=dict(schema='heptakernel.whole-call-directory-dispatch-v1-compile.v1',
        status='FAIL',source=identity(output/'source.hepta'),original_source=identity(SOURCE),
        compiler=identity(compiler),binding=source_binding(),runs=[],native_calls=0,guest_executions=0)
    results=[]
    try:
        for i in range(2):
            process=subprocess.run([str(compiler)],input=source,capture_output=True,
                env={'PATH':''},cwd=output,timeout=90)
            prefix=output/('compile-'+str(i))
            out,err=prefix.with_suffix('.stdout'),prefix.with_suffix('.stderr')
            out.write_bytes(process.stdout);err.write_bytes(process.stderr)
            receipt['runs'].append(dict(index=i,command=[str(compiler)],environment={'PATH':''},
                timeout_seconds=90,exit_code=process.returncode,stdout=identity(out),stderr=identity(err)))
            assert process.returncode==0 and process.stdout.startswith(b'\x7fELF')
            results.append(process.stdout)
        assert results[0]==results[1]
        obj=output/'dispatch.o';obj.write_bytes(results[0])
        receipt.update(status='COMPILED',object=identity(obj),contract=inspect_object(results[0]),
                       identical_native_compiles=2)
        assert source==SOURCE.read_bytes() and identity(compiler)==receipt['compiler']
    except BaseException as error:
        receipt['error']=repr(error);raise
    finally:write_json(output/'report.json',receipt)
    return receipt

def verify(receipt):
    assert receipt['status']=='COMPILED' and receipt['binding']==source_binding()
    assert identity(receipt['original_source']['path'])==receipt['original_source']
    assert identity(receipt['source']['path'])==receipt['source']
    assert receipt['source']['sha256']==receipt['original_source']['sha256']
    assert identity(receipt['compiler']['path'])==receipt['compiler']
    raw=Path(receipt['object']['path']).read_bytes()
    assert identity(receipt['object']['path'])==receipt['object']
    assert len(receipt['runs'])==receipt['identical_native_compiles']==2
    for row in receipt['runs']:
        assert row['exit_code']==0 and row['timeout_seconds']==90 and row['environment']=={'PATH':''}
        assert row['command']==[receipt['compiler']['path']]
        assert identity(row['stdout']['path'])==row['stdout']
        assert identity(row['stderr']['path'])==row['stderr']
        assert Path(row['stdout']['path']).read_bytes()==raw
    assert inspect_object(raw)==receipt['contract']
    return receipt
