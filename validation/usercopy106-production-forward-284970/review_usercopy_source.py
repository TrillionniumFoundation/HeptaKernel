#!/usr/bin/env python3
"""Read and compare exact source only; no project import or native execution."""
import argparse
import ast
import copy
import hashlib
import json
from pathlib import Path


def blob(raw):
    return hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()


class HistoricalBranch(ast.NodeTransformer):
    def visit_Assign(self, node):
        if len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) and node.targets[0].id == 'is_fionbio':
            return None
        return self.generic_visit(node)

    def visit_If(self, node):
        if isinstance(node.test, ast.Name) and node.test.id == 'is_fionbio':
            return [self.visit(child) for child in node.orelse]
        if (isinstance(node.test, ast.UnaryOp) and isinstance(node.test.op, ast.Not)
                and isinstance(node.test.operand, ast.Name) and node.test.operand.id == 'is_fionbio'):
            return [self.visit(child) for child in node.body]
        return self.generic_visit(node)

    def visit_BoolOp(self, node):
        if ast.dump(node, include_attributes=False) == ast.dump(ast.parse('inventories and not is_fionbio', mode='eval').body, include_attributes=False):
            return ast.Name(id='inventories', ctx=ast.Load())
        return self.generic_visit(node)


def main():
    p=argparse.ArgumentParser()
    p.add_argument('--audit-root', type=Path, required=True)
    p.add_argument('--candidate', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    args=p.parse_args()
    root=args.audit_root.resolve()
    entries=json.loads((root/'source-manifest.json').read_bytes())+json.loads((root/'more-source-manifest.json').read_bytes())
    assert len(entries)==len({e['path'] for e in entries})==39
    sources={}
    for entry in entries:
        raw=(root/entry['path']).read_bytes()
        assert blob(raw)==entry['sha'] and len(raw)==entry['size']
        assert not (root/entry['path']).is_symlink()
        sources[entry['path']]={'git_blob_sha1':blob(raw),'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
    original_raw=(root/'tests/disk_init_usercopy_runtime_build_support.py').read_bytes()
    candidate_raw=args.candidate.read_bytes()
    assert blob(original_raw)=='c8014c3821f49aa3d08ae627e973ecd8c90a0f44'
    assert blob(candidate_raw)=='f6465b43ef1f39d28d8e233f808cd5e08034641e'
    original=ast.parse(original_raw)
    candidate=ast.parse(candidate_raw)
    compile(candidate, str(args.candidate), 'exec')
    old_functions={n.name:n for n in original.body if isinstance(n, ast.FunctionDef)}
    new_functions={n.name:n for n in candidate.body if isinstance(n, ast.FunctionDef)}
    assert set(new_functions)==set(old_functions)|{'bind_fionbio_userviews_inventory'}
    unchanged=[]
    for name, function in old_functions.items():
        if name=='linked_binding':
            continue
        assert ast.dump(function,include_attributes=False)==ast.dump(new_functions[name],include_attributes=False),name
        unchanged.append(name)
    linked=new_functions['linked_binding']
    assignments=[n for n in ast.walk(linked) if isinstance(n,ast.Assign)
        and len(n.targets)==1 and isinstance(n.targets[0],ast.Name) and n.targets[0].id=='is_fionbio']
    assert len(assignments)==2
    assert ast.dump(assignments[0].value)==ast.dump(ast.Constant(False))
    selector=ast.parse("userviews_inventory['kind']==inventory_support.FIONBIO_KIND",mode='eval').body
    assert ast.dump(assignments[1].value)==ast.dump(selector)
    specialized=HistoricalBranch().visit(copy.deepcopy(linked))
    assert ast.dump(specialized,include_attributes=False)==ast.dump(old_functions['linked_binding'],include_attributes=False)
    report=dict(schema='heptakernel.usercopy106-production-source-replay.v1',status='PASS',
        base_commit='5a65bec5e3940a3b60f0f99fc36cae65c8146cb2',
        source_files=sources,candidate=dict(path=str(args.candidate.resolve()),bytes=len(candidate_raw),
            git_blob_sha1=blob(candidate_raw),sha256=hashlib.sha256(candidate_raw).hexdigest()),
        original_functions_unchanged=unchanged,
        legacy_none_104_105_linked_binding_AST_exact_after_nonFIONBIO_specialization=True,
        selector_only_explicit_FIONBIO_kind=True,project_module_imports=0,
        native_compilations=0,native_entrypoint_executions=0,guest_executions=0,
        complete_runtime_qualification=False,full_linux_acceptance='HOLD')
    args.output.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps(dict(status=report['status'],source_files=len(sources),candidate=report['candidate'],
        unchanged_functions=len(unchanged),legacy_AST_exact=True,native_compilations=0,guest_executions=0),sort_keys=True))


if __name__=='__main__':
    main()
