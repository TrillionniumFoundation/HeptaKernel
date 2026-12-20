"""Derive inherited source custody from the exact published legacy freeze loop."""
from pathlib import Path
import ast
import hashlib
import json
import sys
import textwrap

assert __debug__ and not sys.flags.optimize
root=Path(sys.argv[1]).resolve()
sys.path[:0]=[str(root/'tools'),str(root/'tests')]
import build_disk_init_timer_activate_native as entry
import disk_init_timer_activate_runtime_build_support as current

# This module is already imported by the real native102 entry closure.
# Importing it specially would change the context being measured.
assert 'build_hia_vfs_read_stage' in sys.modules
origin=sys.modules['build_hia_vfs_read_stage']
origin_path=Path(origin.__file__).resolve()
assert origin_path==root/'tools/build_hia_vfs_read_stage.py'
raw=origin_path.read_bytes()
function=[node for node in ast.parse(raw).body if isinstance(node,ast.FunctionDef) and node.name=='build_bundle']
assert len(function)==1
loops=[node for node in ast.walk(function[0]) if isinstance(node,ast.For)
    and isinstance(node.target,ast.Name) and node.target.id=='module'
    and 'vars(module)' in ast.unparse(node)]
assert len(loops)==1

ROOT=root
literal='''for module in tuple(sys.modules.values()):
    filename = getattr(module, '__file__', None)
    if filename:
        path = Path(filename).resolve()
        if path.is_relative_to(ROOT) and path.is_file():
            paths.add(path)
            paths.update(v.resolve() for v in vars(module).values()
                         if isinstance(v, Path) and v.is_file()
                         and v.resolve().is_relative_to(ROOT))
'''
old_ast=ast.dump(loops[0],include_attributes=False)
assert old_ast==ast.dump(ast.parse(literal).body[0],include_attributes=False)
def canonical_ast(value):
    if isinstance(value, ast.AST):
        return dict(node_type=type(value).__name__, fields=[
            [name, canonical_ast(child)] for name, child in ast.iter_fields(value)])
    if isinstance(value, list):
        return dict(value_type='list', items=[canonical_ast(child) for child in value])
    assert type(value) in (str, int, bool, type(None)), ('unexpected AST field scalar', type(value).__name__)
    return dict(value_type=type(value).__name__, value=value)

structure=canonical_ast(loops[0])
assert structure==canonical_ast(ast.parse(literal).body[0])
canonical_json=json.dumps(structure,sort_keys=True,separators=(',',':'))

base=set(current.base.source_paths())
scope=dict(paths=set(base),sys=sys,Path=Path,ROOT=root)
# Execute only the independently checked, unmodified read-only collection loop.
exec(compile(ast.Module(body=[loops[0]],type_ignores=[]),str(origin_path),'exec'),scope)
paths=scope['paths']
names=sorted(str(path.relative_to(root)) for path in paths)
assert len(names)==len(set(names)) and all((root/name).is_file() for name in names)
print(json.dumps(dict(status='PASS_EXACT_INHERITED_SOURCE_CONTEXT_ONLY',source_paths=names,
    source_files=len(names),base_source_files=len(base),
    declared_non_python_additions=sorted(str(path.relative_to(root)) for path in paths-base),
    retained_freeze_source=dict(path=str(origin_path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest()),
    retained_freeze_loop_AST_sha256=hashlib.sha256(canonical_json.encode()).hexdigest(),
    retained_freeze_loop_AST_serialization='explicit-node-fields-and-scalar-types.v1',
    retained_freeze_loop_AST_structure=structure,
    retained_freeze_loop_display_AST_sha256=hashlib.sha256(old_ast.encode()).hexdigest(),
    python_version=sys.version,
    exact_original_freeze_loop_preserved=True,report_inputs_used_to_derive_expectation=False,
    native_entries=0,guest_executions=0,new_compilations=0),sort_keys=True))
