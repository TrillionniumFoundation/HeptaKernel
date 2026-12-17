import ast,hashlib,json,sys
p=json.load(sys.stdin);raw=p["candidate"].encode()
git_blob=hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
assert git_blob==p["candidate_git_blob"]
assert hashlib.sha256(p["original"].encode()).hexdigest()==p["original_sha256"]
original_tree=ast.parse(p["original"],filename="original-step30.py")
candidate_tree=ast.parse(p["candidate"],filename=p["path"])
compile(candidate_tree,p["path"],"exec",dont_inherit=True,optimize=0)
def unwrap(content):
 assert content.startswith(p["header"]) and content.endswith(p["footer"])
 wrapped=content[len(p["header"]):-len(p["footer"])]
 lines=wrapped.split("\n")
 assert all(not line or line.startswith("    ") for line in lines)
 return "\n".join(line[4:] if line else "" for line in lines)
def strip_blocks(body):
 for block in p["blocks"]:
  assert body.count(block["content"])==1,block["name"]
  body=body.replace(block["content"],"")
 return body
def restore(body):
 for row in reversed(p["mappings"]):
  needle=row["replacement"]+"\n"
  assert body.count(needle)==1,row["workflow_line"]
  body=body.replace(needle,row["original"]+"\n")
 return body
mapped=strip_blocks(unwrap(p["candidate"]))
assert restore(mapped)==p["original"]
def assertions(tree): return sorted((n for n in ast.walk(tree) if isinstance(n,ast.Assert)),key=lambda n:n.lineno)
original_asserts=assertions(original_tree);mapped_asserts=assertions(ast.parse(mapped))
assert len(original_asserts)==len(mapped_asserts)==1432
changed=[]
for before,after in zip(original_asserts,mapped_asserts):
 if ast.dump(before,include_attributes=False)!=ast.dump(after,include_attributes=False):
  changed.append(before.lineno+348)
assert changed==[row["workflow_line"] for row in p["mappings"]]
assert len(changed)==44 and 1432-len(changed)==1388
main=next(n for n in candidate_tree.body if isinstance(n,ast.FunctionDef) and n.name=="main")
native_assignments=[n for n in ast.walk(main) if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=="native" for t in n.targets)]
assert len(native_assignments)==1 and ast.dump(native_assignments[0].value,include_attributes=False)==ast.dump(ast.parse("built['native']",mode="eval").body,include_attributes=False)
for n in ast.walk(main):
 if isinstance(n,ast.Assign):
  for t in n.targets:
   if isinstance(t,ast.Subscript) and isinstance(t.value,ast.Name):
    assert t.value.id not in ("built","native","syscall_proof")
mutations=[
 ("preserved-host-controls", "assert stop_replay['boundary_replays'] == 32 and stop_replay['compiled_control_calls'] == 41", "assert stop_replay['boundary_replays'] == 32 and stop_replay['compiled_control_calls'] == 40"),
 ("historical-GET104-relabeled", "assert get_binding['native_object_count'] == 104 and get_binding['current_source_predecessor_objects'] == 103", "assert get_binding['native_object_count'] == 105 and get_binding['current_source_predecessor_objects'] == 103"),
 ("current105-relaxed", "assert built['native_linked_object_count'] == native['linked_object_count'] == 105", "assert built['native_linked_object_count'] >= native['linked_object_count'] >= 105"),
 ("complete-profile-admission-deleted", "assert _nb_facade.profile(built) is _nb_runtime", "pass"),
 ("fullLinux-falsely-promoted", "full_linux_acceptance='HOLD',full_hia_rewrite_complete=False)", "full_linux_acceptance='PASS',full_hia_rewrite_complete=True)"),
]
controls=[]
for name,before,after in mutations:
 assert p["candidate"].count(before)==1,name
 altered=p["candidate"].replace(before,after)
 try:
  reconstructed=restore(strip_blocks(unwrap(altered)))
  assert reconstructed==p["original"]
 except AssertionError:
  controls.append(dict(name=name,status="REJECT"))
 else:
  raise AssertionError("source constraint regression escaped: "+name)
assert len(controls)==5
print(json.dumps(dict(status="PASS",path=p["path"],git_blob=git_blob,bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),python=sys.version,
 original_python_bytes=len(p["original"].encode()),original_python_sha256=p["original_sha256"],
 original_assert_statements=1432,mapped_assertions=44,unchanged_assertions=1388,
 candidate_assert_statements=len(assertions(candidate_tree)),added_assert_statements=len(assertions(candidate_tree))-1432,
 exact_inverse_source_reconstruction=True,whole_current_native_never_replaced_with_prefix=True,
 source_regression_controls=controls,added_blocks=[b["name"] for b in p["blocks"]],
 AST_compiled=True,checker_business_logic_executed=False,native_executions=0,guest_boots=0,
 default105_qualified=False,full_linux_acceptance="HOLD"),sort_keys=True))
