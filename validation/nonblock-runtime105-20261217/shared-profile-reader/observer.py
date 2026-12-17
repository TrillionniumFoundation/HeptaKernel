import ast, copy, hashlib, json, platform, sys, tempfile, traceback, types
from pathlib import Path

sources=json.loads(sys.stdin.read())
sha=lambda raw:hashlib.sha256(raw).hexdigest()
git_blob=lambda raw:hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
trees={}
for name,row in sources.items():
    raw=row["content"].encode()
    assert git_blob(raw)==row["sha"], (name,git_blob(raw),row["sha"])
    trees[name]=ast.parse(row["content"],filename=row["path"])
    compile(trees[name],row["path"],"exec")
before="assert json.loads(Path(receipt['path']).read_bytes())==inventory"
after="assert selected.native.read_metadata_inventory(receipt['path'])==inventory"
old=sources["old_profile"]["content"];new=sources["new_profile"]["content"]
assert old.count(before)==new.count(after)==1
assert new.replace(after,before,1)==old
assert ast.dump(ast.parse(new.replace(after,before,1)),include_attributes=False)==ast.dump(trees["old_profile"],include_attributes=False)

def function(tree,name):
    found=[node for node in tree.body if isinstance(node,ast.FunctionDef) and node.name==name]
    assert len(found)==1
    return found[0]

codec=types.ModuleType("nonblock_sixth_reader_fixture_codec")
exec(compile(trees["codec"],sources["codec"]["path"],"exec"),codec.__dict__)
native=types.ModuleType("nonblock_sixth_reader_fixture_native")
native.Path=Path;native.inventory_codec=codec
selected_functions=[function(trees["native_api"],name) for name in
                    ("decode_metadata_inventory","read_metadata_inventory")]
exec(compile(ast.Module(body=selected_functions,type_ignores=[]),
             sources["native_api"]["path"],"exec"),native.__dict__)

def authored_maps(name,names):
    scope={}
    selected=[]
    for node in trees[name].body:
        if isinstance(node,ast.Assign) and len(node.targets)==1 and isinstance(node.targets[0],ast.Name):
            key=node.targets[0].id
            if key in names:
                # Only the pinned literal scalar names and authored signature maps.
                assert not any(isinstance(part,(ast.Call,ast.Attribute,ast.Subscript)) for part in ast.walk(node.value))
                scope[key]=eval(compile(ast.Expression(node.value),sources[name]["path"],"eval"),
                                {"__builtins__":{}},scope)
                selected.append(key)
    assert set(selected)==set(names)
    return scope["IMPORTS"],scope["EXPORTS"]

maps=[
    authored_maps("stop",("EXPORT","REPORT","IMPORTS","EXPORTS")),
    authored_maps("activation",("EXPORT","IDT","TSS","IMPORTS","EXPORTS")),
    authored_maps("paging",("EXPORT","RELOAD","PIC","IMPORTS","EXPORTS")),
]
assert sum(len(a)+len(b) for a,b in maps)==8
for (imports,exports),(expected_imports,expected_exports) in zip(maps,codec.SIGNATURE_NAMES):
    assert set(imports)==set(expected_imports) and set(exports)==set(expected_exports)
    assert all(type(v) is tuple for v in list(imports.values())+list(exports.values()))

def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw))

inventory_support=types.ModuleType("disk_init_tls_runtime_binding_support")
inventory_support.NONBLOCK_KIND=codec.KIND
inventory_support.TLS_GET_KIND="disk-init-stop-activation-paging-boot-observe-tls-get-v1"
builder=types.ModuleType("build_disk_init_nonblock_runtime")
builder.native=native
native.SCHEMA="heptakernel.disk-init-nonblock-runtime-native-build.v1"
binder_calls=[]
elf_calls=[]
typed={}
def metadata_inventory(report):
    assert report==native_report
    return typed
native.metadata_inventory=metadata_inventory

# These two boundaries are explicit fixture stubs. They do not parse or bind ELF.
def fixture_elf(raw):
    assert raw in fixture_image_bytes
    elf_calls.append(sha(raw))
    return dict(fixture_raw_sha256=sha(raw))
def fixture_bind_inventory(image,inventory):
    assert image["fixture_raw_sha256"] in fixture_image_hashes
    assert inventory is typed
    binder_calls.append(image["fixture_raw_sha256"])
    return dict(kind=codec.KIND,native_object_count=105,
                all_105_raw_objects_reread=True,all_105_complete_original_texts_bound=True,
                fixture_stub_only=True)
inventory_support.bind_inventory=fixture_bind_inventory
sys.modules[inventory_support.__name__]=inventory_support
sys.modules[builder.__name__]=builder
native_report=dict(schema=native.SCHEMA,status="COMPILED",linked_object_count=105)

def compiled_profile(which):
    namespace=dict(__name__="sixth_reader_"+which,sys=sys,json=json,Path=Path,
                   identity=identity,elf=fixture_elf)
    node=function(trees[which],"profile")
    exec(compile(ast.Module(body=[node],type_ignores=[]),
                 sources[which]["path"]+"@"+sources[which]["sha"],"exec"),namespace)
    return namespace["profile"]

old_profile=compiled_profile("old_profile")
new_profile=compiled_profile("new_profile")
observations=[]
with tempfile.TemporaryDirectory(prefix="heptakernel-nonblock-sixth-reader-284970-") as directory:
    directory=Path(directory)
    object_paths=[str(directory/("fixture-object-%03d.o"%i)) for i in range(105)]
    object_hashes=[sha(("synthetic-object-%03d"%i).encode()) for i in range(105)]
    callers=[dict(row=dict(path=object_paths[93+i],object_sha256=object_hashes[93+i]),
                  imports=imports,exports=exports)
             for i,(imports,exports) in enumerate(maps)]
    typed=dict(kind=codec.KIND,object_paths=object_paths,object_sha256=object_hashes,
               callers=callers,tls_frame={},tls_get_copyout={},nonblock={})
    raw=json.dumps(typed,indent=2,sort_keys=True).encode()+b"\n"
    inventory_path=directory/"complete105-metadata-inventory.json"
    inventory_path.write_bytes(raw)
    plain=json.loads(raw)
    changed_paths=[]
    for i,(left,right) in enumerate(zip(plain["callers"],typed["callers"])):
        for field in ("imports","exports"):
            for name,signature in right[field].items():
                assert type(signature) is tuple and type(left[field][name]) is list
                assert left[field][name]==list(signature)
                changed_paths.append("callers[%d].%s.%s"%(i,field,name))
    assert len(changed_paths)==8 and plain!=typed
    restored=native.read_metadata_inventory(inventory_path)
    assert restored==typed
    assert codec.to_json_inventory(restored)==plain

    fixture_image_bytes=(b"explicit fixture: linked ELF parsing is stubbed\n",
                         b"explicit fixture: image ELF parsing is stubbed\n")
    fixture_image_hashes=tuple(map(sha,fixture_image_bytes))
    image_rows={}
    for key,value in zip(("linked","image"),fixture_image_bytes):
        path=directory/(key+".fixture-bytes")
        path.write_bytes(value);image_rows[key]=identity(path)
    report=dict(schema="heptakernel.disk-init-nonblock-runtime-build.v1",
                native=native_report,native_linked_object_count=105,
                executable=dict(image_rows,nonblock_metadata_inventory=identity(inventory_path)))

    try:
        old_profile(report)
    except AssertionError:
        old_trace=traceback.format_exc()
        assert "line 59" in old_trace
        observations.append(dict(name="old-public-profile",result="REJECTED",
                                 exception="AssertionError",traceback=old_trace))
    else:
        raise AssertionError("old profile unexpectedly accepted wire lists")
    assert len(binder_calls)==len(elf_calls)==2
    assert new_profile(report) is builder
    assert len(binder_calls)==len(elf_calls)==4
    observations.append(dict(name="new-public-profile",result="RETURNED_EXPECTED_PROFILE",
                             synthetic_elf_binder_calls=2))

    def rejected(name,contents,refresh_receipt):
        inventory_path.write_bytes(contents)
        candidate=copy.deepcopy(report)
        if refresh_receipt:
            candidate["executable"]["nonblock_metadata_inventory"]=identity(inventory_path)
        calls_before=len(binder_calls)
        try:
            new_profile(candidate)
        except (AssertionError,ValueError) as error:
            observations.append(dict(name=name,result="REJECTED",exception=type(error).__name__,
                                     message=str(error),synthetic_elf_binder_calls=len(binder_calls)-calls_before))
        else:
            raise AssertionError("mutated metadata accepted: "+name)
        finally:
            inventory_path.write_bytes(raw)
        assert len(binder_calls)-calls_before==2

    rejected("changed-file-without-receipt-refresh",raw+b" ",False)
    duplicate=b'{"kind":'+json.dumps(codec.KIND).encode()+b','+raw.lstrip()[1:]
    rejected("duplicate-json-key-after-receipt-refresh",duplicate,True)
    changed=copy.deepcopy(plain)
    key=next(iter(changed["callers"][0]["exports"]))
    changed["callers"][0]["exports"][key][1]=2
    changed_raw=json.dumps(changed,sort_keys=True).encode()
    assert codec.loads_inventory(changed_raw)!=typed
    rejected("well-shaped-authored-signature-value-changed",changed_raw,True)

    summary=dict(
        schema="heptakernel.nonblock-sixth-metadata-reader-regression.v1",
        status="PURE_PYTHON_READER_REGRESSION_PASS",
        platform=platform.platform(),python=sys.version,
        source_identities={key:dict(path=row["path"],git_blob=row["sha"],
                                  bytes=len(row["content"].encode()),sha256=sha(row["content"].encode()))
                           for key,row in sources.items()},
        sources_parsed_and_compiled=len(sources),
        original_profile_restored_exactly=True,profile_patch_expression_count=1,
        all_other_source_bytes_and_ast_unchanged=True,
        authored_signature_count=8,wire_tuple_list_difference_paths=changed_paths,
        old_plain_json_equals_authored_inventory=False,
        new_public_native_read_api_equals_authored_inventory=True,
        public_profile_function_executed=True,
        explicit_dependency_stubs=["disk_init_tls_runtime_binding_support.bind_inventory",
                                   "ELF parser","native.metadata_inventory fixture provider"],
        real_file_identity_checks=True,real_inventory_codec_and_public_read_functions=True,
        actual_native_builds=0,actual_native_executions=0,actual_guest_executions=0,
        actual_elf_binding_proofs=0,runtime_qualified=False,full_linux_acceptance="HOLD",
        rejection_controls=3,observations=observations)
    print(json.dumps(summary,indent=2,sort_keys=True),flush=True)
