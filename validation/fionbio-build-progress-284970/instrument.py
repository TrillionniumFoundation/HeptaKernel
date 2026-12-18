import ast
import json
from pathlib import Path

ROOT=Path(__file__).resolve().parent
BASE=ROOT/'baseline'
OUT=ROOT/'source'
path='tools/build_disk_init_fionbio_runtime.py'
source=(BASE/path).read_text()
raw=source.encode()
lines=raw.splitlines(keepends=True)
offset=[0]
for line in lines:offset.append(offset[-1]+len(line))
edits=[]; ledger=[]
for function in ast.parse(source).body:
    if not isinstance(function,ast.FunctionDef) or function.name not in ('build','verify_runtime'):continue
    prefix='build' if function.name=='build' else 'verify'
    verification_index=0
    for node in sorted(ast.walk(function),key=lambda n:(getattr(n,'lineno',0),getattr(n,'col_offset',0))):
        if not isinstance(node,ast.Call):continue
        name=ast.get_source_segment(source,node.func)
        wanted=name in ('native.build','native.link_native','native.verify_build','native.linked_binding',
            'native.read_metadata_inventory','native.metadata_inventory','resource_layout.binding',
            'boot_stack.prove','fault_stack.prove','syscall_exit_stack.prove','artifact_manifest','verify_runtime')
        wanted=wanted or (isinstance(node.func,ast.Name) and node.func.id.endswith('_binding'))
        if not wanted:continue
        label=prefix+'.'+name.removesuffix('.prove').replace('.','_')
        if name=='verify_runtime':
            verification_index+=1
            label='build.verify_before_manifest' if verification_index==1 else 'build.verify_after_manifest'
        start=offset[node.lineno-1]+node.col_offset
        end=offset[node.end_lineno-1]+node.end_col_offset
        expr=raw[start:end].decode();assert expr.startswith(name+'(') and expr.endswith(')')
        inside=expr[len(name)+1:-1]
        replacement='progress_log.call('+repr(label)+', '+name+(', '+inside if inside else '')+')'
        edits.append((start,end,replacement.encode()))
        ledger.append(dict(function=function.name,original_line=node.lineno,call=name,phase=label))
for earlier,later in zip(sorted(edits),sorted(edits)[1:]):assert earlier[1]<=later[0]
for start,end,replacement in sorted(edits,reverse=True):raw=raw[:start]+replacement+raw[end:]
source=raw.decode()
source=source.replace('import disk_init_fionbio_transport_binding as fionbio_transport\n',
    'import disk_init_fionbio_transport_binding as fionbio_transport\nimport disk_init_fionbio_progress as progress_log\n',1)
source=source.replace('def runtime_source_paths():return ',
    'def runtime_source_paths():return {Path(progress_log.__file__).resolve()}|',1)

def wrap(first,last,label):
    global source
    rows=source.splitlines(keepends=True)
    starts=[i for i,line in enumerate(rows) if line.rstrip('\n')==first]
    ends=[i for i,line in enumerate(rows) if line.rstrip('\n')==last]
    assert len(starts)==len(ends)==1,(first,last,starts,ends)
    a,b=starts[0],ends[0];assert a<=b
    indent=first[:len(first)-len(first.lstrip())]
    rows[a:b+1]=[indent+'with progress_log.phase('+repr(label)+'):\n']+['    '+line if line.strip() else line for line in rows[a:b+1]]
    source=''.join(rows)

wrap("        paths=source_paths();sources={str(p.relative_to(ROOT)):identity(p) for p in paths}",
     "        report.update(source_inputs=sources,tools=tools);save()",'build.sources_and_tools')
wrap("        observer=output/'runtime.o';commands=[]",
     "        assert all(word not in BOOT.read_text() for word in ('SCENARIO','CALL_COUNT','isa-debug-exit','.incbin'))",'build.assembly')
wrap("    for name,row in report['source_inputs'].items():",
     "        row=report['executable'][key];assert identity(row['path'])==row",'verify.sources_tools_images')
wrap("        manifest=Path(report['artifact_manifest']['path']);raw=manifest.read_bytes()",
     "            data=(Path(report['output'])/name).read_bytes();assert row==dict(bytes=len(data),sha256=sha(data))",'verify.artifact_manifest')
old="        report=verify_runtime(args.verify_only.resolve())"
new="        with progress_log.observe(args.verify_only.resolve().parent):\n            report=progress_log.call('verify.entry',verify_runtime,args.verify_only.resolve())"
assert source.count(old)==1;source=source.replace(old,new,1)
old="    report=build(args.output,args)"
new="    with progress_log.observe(args.output):\n        report=progress_log.call('build.entry',build,args.output,args)"
assert source.count(old)==1;source=source.replace(old,new,1)
ast.parse(source);(OUT/path).write_text(source)

path='tools/ensure_disk_init_fionbio_runtime.py'
source=(BASE/path).read_text()
source=source.replace('from uuid import uuid4\n','from uuid import uuid4\nimport disk_init_fionbio_progress as progress_log\n',1)
rows=source.splitlines(keepends=True)
function=next(node for node in ast.parse(source).body if isinstance(node,ast.FunctionDef) and node.name=='run_logged')
a,b=function.lineno,function.end_lineno
body=''.join(rows[a:b])
old='                stdout=stdout, stderr=stderr, timeout=7200, check=False,\n'
assert body.count(old)==1
body=body.replace(old,old+'                **progress.subprocess_options(),\n',1)
old='    write_json(directory / (stem + ".status.json"), {"exit_code": status})\n'
assert body.count(old)==1
body=body.replace(old,'    progress.exit_code = status\n'+old,1)
rows[a:b]=['    with progress_log.command(directory, stem) as progress:\n']+['    '+line if line.strip() else line for line in body.splitlines(keepends=True)]
source=''.join(rows);ast.parse(source);(OUT/path).write_text(source)
(ROOT/'instrumentation-ledger.json').write_text(json.dumps(ledger,indent=2)+'\n')
print(json.dumps(dict(status='AUTHORED',wrapped_calls=len(ledger),builder_bytes=(OUT/'tools/build_disk_init_fionbio_runtime.py').stat().st_size)))
