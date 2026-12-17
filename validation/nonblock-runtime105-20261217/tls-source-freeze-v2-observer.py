import ast,copy,hashlib,json,pathlib,platform,sys,tempfile,types
payload=json.load(sys.stdin)
def blob(raw): return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
def node_dump(node): return ast.dump(node,include_attributes=False)
rows=[payload["old"],payload["candidate"]]+payload["dependencies"]
trees={}
for index,row in enumerate(rows):
 raw=row["content"].encode(); assert blob(raw)==row["git_blob"],row["path"]
 tree=ast.parse(raw,filename=row["path"]);compile(tree,row["path"],"exec",dont_inherit=True,optimize=0)
 trees[index]=tree
 print(json.dumps(dict(event="syntax",path=row["path"],git_blob=blob(raw),sha256=hashlib.sha256(raw).hexdigest(),bytes=len(raw),role="old" if index==0 else "candidate" if index==1 else "dependency")))
def oracle_import(node):
 return isinstance(node,ast.Import) and len(node.names)==1 and node.names[0].name=="disk_init_usercopy_runtime_support" and node.names[0].asname=="copy_reference"
old,new=trees[0],trees[1]
old_imports=[node for node in ast.walk(old) if oracle_import(node)]
new_imports=[node for node in ast.walk(new) if oracle_import(node)]
assert len(old_imports)==len(new_imports)==1
assert old_imports[0] not in old.body and new_imports[0] in new.body
old_run=next(node for node in old.body if isinstance(node,ast.FunctionDef) and node.name=="run_case")
assert old_imports[0] in list(ast.walk(old_run))
class RemoveOracle(ast.NodeTransformer):
 def visit_Import(self,node): return None if oracle_import(node) else node
assert node_dump(RemoveOracle().visit(copy.deepcopy(old)))==node_dump(RemoveOracle().visit(copy.deepcopy(new)))
assert [node_dump(n) for n in ast.walk(old) if isinstance(n,ast.Assert)]==[node_dump(n) for n in ast.walk(new) if isinstance(n,ast.Assert)]
main=next(node for node in new.body if isinstance(node,ast.FunctionDef) and node.name=="main")
freezes=[node.lineno for node in ast.walk(main) if isinstance(node,ast.Call) and isinstance(node.func,ast.Attribute) and isinstance(node.func.value,ast.Name) and node.func.value.id=="baseline" and node.func.attr=="source_paths"]
runs=[node.lineno for node in ast.walk(main) if isinstance(node,ast.Call) and isinstance(node.func,ast.Name) and node.func.id=="run_case"]
assert len(freezes)==len(runs)==1 and freezes[0]<runs[0]
root=pathlib.Path(tempfile.mkdtemp(prefix="heptakernel-tls-source-freeze-f8b8-")).resolve()
for row in [payload["candidate"]]+payload["dependencies"]:
 path=root/row["path"];path.parent.mkdir(parents=True,exist_ok=True);path.write_text(row["content"])
 assert blob(path.read_bytes())==row["git_blob"]
baseline=next(row for row in payload["dependencies"] if row["path"]=="tests/test_disk_init_runtime.py")
collector=next(node for node in ast.parse(baseline["content"]).body if isinstance(node,ast.FunctionDef) and node.name=="source_paths")
collector_code=compile(ast.Module(body=[collector],type_ignores=[]),baseline["path"],"exec")
base_modules={"tls_set":types.SimpleNamespace(__file__=str(root/payload["candidate"]["path"])),"baseline":types.SimpleNamespace(__file__=str(root/baseline["path"]))}
required=[row["path"] for row in payload["dependencies"] if row["path"]!=baseline["path"]]
assert len(required)==5 and payload["oracle"] in required
def collect(module_files):
 modules={**base_modules,**{name:types.SimpleNamespace(__file__=str(root/name)) for name in module_files}}
 support=types.SimpleNamespace(runtime=types.SimpleNamespace(source_paths=lambda: [root/payload["candidate"]["path"]]),disk=types.SimpleNamespace(USER_PROGRAM_TEMPLATE=root/baseline["path"]))
 namespace=dict(Path=pathlib.Path,ROOT=root,__file__=str(root/baseline["path"]),sys=types.SimpleNamespace(modules=modules),support=support)
 exec(collector_code,namespace)
 return namespace["source_paths"]()
before=collect([]);after=collect(required)
missing=sorted(set(required)-{str(p.relative_to(root)) for p in before})
bound=sorted(set(required)&{str(p.relative_to(root)) for p in after})
assert missing==bound==sorted(required)
def freeze(paths): return {str(p.relative_to(root)):hashlib.sha256(p.read_bytes()).hexdigest() for p in paths}
old_saved,new_saved=freeze(before),freeze(after)
oracle=root/payload["oracle"];original=oracle.read_bytes();oracle.write_bytes(original+b"\n# source-freeze negative control\n")
old_mismatches=sorted(name for name,digest in old_saved.items() if hashlib.sha256((root/name).read_bytes()).hexdigest()!=digest)
new_mismatches=sorted(name for name,digest in new_saved.items() if hashlib.sha256((root/name).read_bytes()).hexdigest()!=digest)
assert old_mismatches==[] and new_mismatches==[payload["oracle"]]
oracle.write_bytes(original)
assert freeze(after)==new_saved
print(json.dumps(dict(event="collector_regression",original_collector_git_blob=baseline["git_blob"],controlled_module_table=True,full_repository_import_executed=False,old_pre_freeze_omissions=missing,candidate_frozen_dependencies=bound,oracle_mutation_detected_before=False,oracle_mutation_detected_after=True,all_original_assertion_ASTs_unchanged=True,only_existing_import_moved=True,old_import_line=old_imports[0].lineno,new_import_line=new_imports[0].lineno,source_freeze_line=freezes[0],run_case_line=runs[0],temporary_directory=str(root))))
print(json.dumps(dict(event="complete",status="PASS",python=sys.version,platform=platform.platform(),full_source_modules_executed=False,original_source_collector_only_executed=True,syntax_checked=len(rows),native_executions=0,guest_boots=0,runtime_qualified=False)))
