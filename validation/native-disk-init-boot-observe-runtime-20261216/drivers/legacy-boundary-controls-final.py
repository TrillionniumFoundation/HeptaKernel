#!/usr/bin/env python3
"""Execute preserved production boundary controls on actual 97-object images."""
import ast,json,sys
from pathlib import Path
ROOT=Path('/home/qian-qi/heptakernel-284970-build/work97')
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_runtime as runtime
import test_disk_init_boot_progress_runtime_binding as progress
import test_disk_init_memory_admit_runtime_binding as memory
OUT=Path(sys.argv[1]).resolve()
INPUT=Path('/home/qian-qi/heptakernel-284970-build/observe97-boot-unit-01/report.json')
def assigned(node,name):
    return isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id==name for t in node.targets)
def production_blocks():
    tree=ast.parse(Path(progress.__file__).read_bytes())
    function=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='run')
    body=next(n for n in function.body if isinstance(n,ast.Try)).body
    def at(name):
        hits=[i for i,n in enumerate(body) if assigned(n,name)]
        assert len(hits)==1,(name,hits)
        return hits[0]
    positive=body[at('binding'):at('stack')]
    target_at=at('targets')
    target_end=next(i for i in range(target_at+1,len(body)) if isinstance(body[i],ast.For)
        and isinstance(body[i].target,ast.Tuple) and any(isinstance(n,ast.Name) and n.id=='image_index' for n in body[i].target.elts))
    symbolic_at=at('symbol_names')
    symbolic_end=next(i for i in range(symbolic_at+1,len(body)) if isinstance(body[i],ast.Assert)
        and 'len(controls)' in ast.unparse(body[i].test))
    assert '136' in ast.unparse(body[symbolic_end].test)
    return positive,body[target_at:target_end],body[symbolic_at:symbolic_end]
def execute(nodes,environment):
    exec(compile(ast.fix_missing_locations(ast.Module(body=nodes,type_ignores=[])),
        progress.__file__,'exec'),environment,environment)
def run():
    OUT.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.observe97-changed-legacy-controls-unit.v1',status='FAIL',
        driver_revision=2,complete_legacy_gates_executed=False,full_source_native_build_executed=False,
        full_runtime_qualified=False,native_executions=0,guest_executions=0,controls=[])
    controls=report['controls']
    def save():(OUT/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    try:
        built=json.loads(INPUT.read_bytes());assert built['status']=='PASS'
        physical=built['physical_binding'];symbols=physical['symbols']
        loads,roots=physical['allocated_load_segments'],physical['resident_roots']
        paths=[Path(built['executable'][key]['path']) for key in ('linked','image')]
        images=[runtime.elf(path.read_bytes()) for path in paths]
        before=[runtime.identity(path) for path in paths]
        sources={str(Path(module.__file__).resolve()):runtime.identity(module.__file__) for module in (runtime,progress,memory)}
        positive,targets,symbolic=production_blocks()
        env=dict(progress.__dict__);env.update(built=built,physical=physical,symbols=symbols,
            loads=loads,roots=roots,paths=paths,output=OUT,controls=controls)
        execute(positive,env);execute(targets,env)
        selected=env['targets'];assert len(selected)==43
        memory_ast=ast.parse(Path(memory.__file__).read_bytes())
        target_nodes=[n for n in ast.walk(memory_ast) if assigned(n,'targets')]
        assert len(target_nodes)==1
        memory_targets=eval(compile(ast.Expression(target_nodes[0].value),memory.__file__,'eval'),memory.__dict__,dict(symbols=symbols))
        assert len(memory_targets)==12
        assert runtime.memory_admit_binding(*paths,symbols,expected_progress_kind=memory.PROGRESS_KIND)==built['native_memory_admit_binding']
        report.update(original_relink_receipt=runtime.identity(INPUT),source_files=sources,
            targets_derived_from_production_test_AST=True,
            production_AST_sha256={name:runtime.sha(ast.dump(ast.Module(body=nodes,type_ignores=[]),include_attributes=False).encode())
                for name,nodes in (('positive',positive),('instruction_targets',targets),('symbol_physical_controls',symbolic))},
            production_target_lists=dict(progress=[dict(label=label,address=address,mask=mask,
                replacement_hex=None if replacement is None else replacement.hex())
                for label,address,mask,replacement in selected],memory=memory_targets),
            complete_positive_progress_and_multiplicity_assertions_executed=True);save()
        for index,(path,image) in enumerate(zip(paths,images,strict=True)):
            for label,address,mask,replacement in selected:
                target=progress.changed_image(path,image,OUT,'progress-'+label,address,mask=mask,replacement=replacement)
                pair=list(paths);pair[index]=target
                progress.reject(str(image['bits'])+'-progress-'+label,
                    lambda:progress.boundary_binding(*pair,symbols),controls,'actual-instruction-bytes')
            for label,address in memory_targets:
                target=progress.changed_image(path,image,OUT,'memory-'+label,address)
                pair=list(paths);pair[index]=target
                memory.reject(str(image['bits'])+'-memory-'+label,
                    lambda:runtime.memory_admit_binding(*pair,symbols,expected_progress_kind=memory.PROGRESS_KIND),controls)
        assert len(controls)==110
        execute(symbolic,env)
        assert len(controls)==len({row['name'] for row in controls})==153
        assert before==[runtime.identity(path) for path in paths]
        assert sources=={path:runtime.identity(path) for path in sources}
        report.update(status='PASS',rejected_controls=153,
            control_groups=dict(progress_instructions=86,memory_instructions=24,
                progress_symbols=28,progress_physical=13,explicit_progress_kind=2),
            original_images_and_production_sources_reread=True)
    except BaseException as error:report['error']=repr(error);raise
    finally:save()
    print(json.dumps({key:report[key] for key in ('status','rejected_controls','complete_legacy_gates_executed','native_executions','guest_executions')}))
if __name__=='__main__':run()
