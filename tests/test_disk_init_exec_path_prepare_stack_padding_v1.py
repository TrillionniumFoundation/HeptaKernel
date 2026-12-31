#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise exact padding and builder boundaries as data, without native calls."""
from __future__ import annotations
import argparse,ast,hashlib,json,shutil,struct,subprocess,sys
from pathlib import Path
from types import SimpleNamespace
ROOT=Path(__file__).resolve().parents[1]
BUILDER='tools/build_disk_init_exec_path_prepare_static_v1.py'
sha=lambda raw:hashlib.sha256(raw).hexdigest()
def save(path,value):path.write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')
def elf_text(raw):
    assert raw[:6]==b'\x7fELF\x02\x01'
    table=struct.unpack_from('<Q',raw,40)[0]
    stride,count,names=struct.unpack_from('<HHH',raw,58)
    assert stride==64
    rows=[struct.unpack_from('<IIQQQQIIQQ',raw,table+i*64) for i in range(count)]
    names=raw[rows[names][4]:rows[names][4]+rows[names][5]]
    found=[r for r in rows if names[r[0]:].split(b'\0',1)[0]==b'.text']
    assert len(found)==1
    return found[0][3:6]
def padding_function(checker):
    selected=[]
    for n in ast.parse(checker.read_bytes(),filename=str(checker)).body:
        if isinstance(n,ast.FunctionDef) and n.name in ('require','check_linker_padding'):selected.append(n)
        elif isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='LINKER_PADDING_BYTES' for t in n.targets):selected.append(n)
    assert len(selected)==3
    assert not any(isinstance(n,(ast.Import,ast.ImportFrom)) for top in selected for n in ast.walk(top))
    namespace={}
    exec(compile(ast.Module(body=selected,type_ignores=[]),str(checker),'exec'),namespace)
    return namespace['check_linker_padding']
def adjust(row,raw):row.update(bytes=len(raw),sha256=sha(raw))
def run_case(checker,original,output,kind,location):
    output.mkdir();evidence=output/'evidence';shutil.copytree(original,evidence)
    report_path=evidence/'report.json';report=json.loads(report_path.read_bytes())
    if kind in ('unknown-builder','changed-success-path'):
        relative='inputs/'+BUILDER;path=evidence/relative;before=path.read_bytes()
        if kind=='unknown-builder':raw=before+b'\n# Synthetic unreviewed third builder edition.\n'
        else:
            old=b"len(binding['objects']) == 18";new=b"len(binding['objects']) == 17"
            assert before.count(old)==1
            raw=before.replace(old,new);assert len(raw)==len(before)
        ast.parse(raw);path.write_bytes(raw)
        adjust(report['artifacts'][relative],raw);adjust(report['source_inputs'][BUILDER],raw)
        expected='Unreviewed complete static builder identity'
    else:
        assert kind=='non-nop-in-gap'
        relative=str(Path(report['graph']['shared_library']['path']).relative_to(Path(report['output'])))
        path=evidence/relative;before=path.read_bytes();raw=bytearray(before);at=location['file_offset']
        assert raw[at:at+2]==bytes.fromhex('6690')
        raw[at:at+2]=bytes.fromhex('31c0');raw=bytes(raw);path.write_bytes(raw)
        adjust(report['artifacts'][relative],raw);adjust(report['graph']['shared_library'],raw)
        expected='Non-padding instruction outside objects at '+hex(location['address'])+': 31c0'
    save(report_path,report)
    save(output/'mutation.json',dict(kind=kind,relative_path=relative,before_sha256=sha(before),after_sha256=sha(raw),bytes_before=len(before),bytes_after=len(raw),original_files_modified=False,subject_executions=0))
    cmd=[sys.executable,'-I','-S','-B',str(checker),'--evidence-root',str(evidence),'--output',str(output/'result'),'--candidate-bytes','262144']
    save(output/'command.json',dict(argv=cmd))
    run=subprocess.run(cmd,capture_output=True,timeout=180)
    (output/'stdout.bin').write_bytes(run.stdout);(output/'stderr.bin').write_bytes(run.stderr)
    (output/'exitcode.txt').write_text(str(run.returncode)+'\n')
    result=json.loads((output/'result/report.json').read_bytes())
    assert run.returncode==1 and result['status']=='FAIL',result
    assert expected in result.get('error',''),result
    assert result.get('complete_input_readback') is not True
    assert result['generated_library_loads']==result['subject_calls']==result['compiler_invocations']==0
    assert len(result['decoder_invocations'])==(1 if kind=='non-nop-in-gap' else 0)
    return dict(kind=kind,status='REJECTED_AS_REQUIRED',exit_code=run.returncode,error=result['error'],decoder_invocations=len(result['decoder_invocations']),report_sha256=sha((output/'result/report.json').read_bytes()))
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--checker',type=Path,default=ROOT/'tools/check_disk_init_exec_path_prepare_stack_v1.py')
    p.add_argument('--evidence-root',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();checker=a.checker.resolve(strict=True);evidence=a.evidence_root.resolve(strict=True);output=a.output.absolute()
    assert output==output.resolve() and not output.exists() and not output.is_relative_to(evidence) and not output.is_relative_to(ROOT)
    output.mkdir(parents=True)
    (output/'control-source.py').write_bytes(Path(__file__).read_bytes());(output/'checker-source.py').write_bytes(checker.read_bytes())
    report=json.loads((evidence/'report.json').read_bytes());assert report['status']=='STATIC_LINKED'
    objects=report['graph']['linked_text_and_metadata']['objects'];order=report['graph']['object_order']
    spans=[(r['base'],r['base']+r['bytes']) for r in objects];fd_start=spans[order.index('fd_plan')][0];address=fd_start-2
    linked=evidence/Path(report['graph']['shared_library']['path']).relative_to(Path(report['output']))
    raw=linked.read_bytes();text_address,text_offset,text_bytes=elf_text(raw);at=text_offset+address-text_address
    assert raw[at:at+2]==bytes.fromhex('6690')
    location=dict(address=address,file_offset=at,raw_hex='6690',operation='xchg',operands='ax,ax')
    check=padding_function(checker)
    def instruction(code,start,operation='nop',operands=''):
        return SimpleNamespace(raw=bytes.fromhex(code),address=start,following=start+len(bytes.fromhex(code)),operation=operation,operands=operands)
    positive=check(instruction('6690',address,'xchg','ax,ax'),spans)
    cases=[('xor-registers','31c0',address),('return','c3',address),('stack-pointer-write','4889c4',address-10),('different-register-exchange','6691',address),('rex-register-exchange','4190',address),('cross-into-object','6690',fd_start-1),('inside-object-is-not-padding','6690',fd_start)]
    negative=[]
    for name,code,start in cases:
        try:check(instruction(code,start),spans)
        except ValueError as error:
            expected='object boundary' if name in ('cross-into-object','inside-object-is-not-padding') else 'Non-padding instruction'
            assert expected in str(error),(name,error)
            negative.append(dict(name=name,raw_hex=code,address=start,status='REJECTED_AS_REQUIRED',error=str(error)))
        else:raise AssertionError('Boundary admitted '+name)
    save(output/'padding-controls.json',dict(actual_regression_location=location,actual_6690_accepted=positive,negative_controls=negative))
    cli=[run_case(checker,evidence,output/k,k,location) for k in ('unknown-builder','changed-success-path','non-nop-in-gap')]
    assert json.loads((evidence/'report.json').read_bytes())==report
    for name,row in report['artifacts'].items():
        original=(evidence/name).read_bytes();assert len(original)==row['bytes'] and sha(original)==row['sha256'],name
    result=dict(schema='heptakernel.exec-path-prepare-stack-static-boundaries.v1',status='PASS',checker_sha256=sha(checker.read_bytes()),original_report_sha256=sha((evidence/'report.json').read_bytes()),positive_padding_controls=1,negative_padding_controls=len(negative),full_cli_negative_controls=cli,original_artifacts_reread=len(report['artifacts']),original_static_evidence_unmodified=True,compiler_invocations=0,subject_calls=0,generated_library_loads=0,guest_executions=0,runtime_qualified=False)
    save(output/'report.json',result);print(json.dumps(result,sort_keys=True))
if __name__=='__main__':main()
