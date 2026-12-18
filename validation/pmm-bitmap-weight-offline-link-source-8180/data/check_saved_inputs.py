#!/usr/bin/env python3
"""Pure saved-object and integer-data checks. Never enters main or starts a child."""
import ast
import base64
import hashlib
import json
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
source=ROOT/"source/observe_pmm_bitmap_weight_offline_links.py.in"
config=ROOT/"source/pmm_bitmap_weight_offline_links.json"
raw=source.read_bytes()
names={"need","identity","parse_elf","dynamic_dependencies","elf","metadata","object_record","signature",
       "align","strict_elf","relocation_rows","admit_objects","planned_layout","patched_sections"}
tree=ast.parse(raw)
selected=[n for n in tree.body if isinstance(n,(ast.Import,ast.ImportFrom))
          or isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id in ("PROFILE","LIBRARY_IDS") for t in n.targets)
          or isinstance(n,ast.FunctionDef) and n.name in names]
namespace={"__name__":"only_saved_data"}
exec(compile(ast.Module(body=selected,type_ignores=[]),str(source),"exec"),namespace)
cfg=json.loads(config.read_bytes())
records=json.loads((ROOT/"data/objects.json").read_bytes())
by_id={}
for rec in records:
    value=base64.b64decode(rec["base64"],validate=True)
    assert namespace["identity"](value)==rec["id"]
    by_id[rec["id"]["git_blob"]]=value
raws={path:by_id[record["identity"]["git_blob"]] for path,record in cfg["objects"].items()}
parsed,typed=namespace["admit_objects"](raws,cfg)
layouts=[]
for command in cfg["commands"]:
    maps,sections,globals_=namespace["planned_layout"](parsed,command)
    patched,relocations=namespace["patched_sections"](parsed,command,maps,globals_)
    layouts.append({"variant":command["variant"],"objects":len(command["objects"]),
                    "sections":sections,"boundaries":{k:globals_[k] for k in ("__kernel_start","__bss_start","__bss_end","__kernel_end")},
                    "relocations":len(relocations),"relocation_types":{str(t):sum(x["type"]==t for x in relocations) for t in (1,2,4,10)},
                    "complete_patched_input_sections":{path+"#"+str(index):namespace["identity"](data)
                                                     for (path,index),data in patched.items()}})
# Manually specified mathematical boundaries, independent of original ELF addresses.
vectors=[
 (1,0,0,0,"0000000000000000"),(1,(1<<64)-1,0,0,"ffffffffffffffff"),
 (1,(1<<64)-1,1,0,None),(1,0,-1,0,None),
 (10,0,0,0,"00000000"),(10,(1<<32)-1,0,0,"ffffffff"),
 (10,1<<32,0,0,None),(10,0,-1,0,None),
 (2,0x1000,-4,0x800,"fc070000"),(4,0x1000,-4,0x800,"fc070000"),
 (2,0,0,1<<31,"00000080"),(4,0,0,1<<31,"00000080"),
 (2,(1<<31)-1,0,0,"ffffff7f"),(4,(1<<31)-1,0,0,"ffffff7f"),
 (2,0,0,(1<<31)+1,None),(4,0,0,(1<<31)+1,None),
 (2,1<<31,0,0,None),(4,1<<31,0,0,None),
]
observations=[]
for typ,s,a,p,expected in vectors:
    width=8 if typ==1 else 4
    rec={"section":1,"section_name":".text","offset":0,"type":typ,"width":width,
         "symbol_index":1,"symbol":{"section":0xfff1,"value":s,"name":"fixed"},
         "addend":a,"original_operand":bytes(width).hex()}
    data={"fixture":{"elf":{"sections":{".text":{"index":1,"row":(0,1,6),"data":bytes(width)}}},
                     "relocations":[rec]}}
    mapping={("fixture",1):{"address":p}}
    command={"objects":["fixture"],"relocations":1}
    try:
        result,_=namespace["patched_sections"](data,command,mapping,{})
        actual=result[("fixture",1)].hex()
        assert expected is not None and actual==expected,(typ,s,a,p,actual,expected)
        observations.append({"kind":typ,"S":s,"A":a,"P":p,"hex":actual,"rejected":False})
    except ValueError:
        assert expected is None,(typ,s,a,p,expected)
        observations.append({"kind":typ,"S":s,"A":a,"P":p,"rejected":True})
old_specs={
 "original-driver.py.txt":["need","identity","parse_elf","dynamic_dependencies"],
 "original-elf.py.txt":["elf"],
 "original-metadata.py.txt":["metadata","object_record","signature"],
 "original-ownership.py.txt":["owned_child_pids","begin_child_ownership","close_owned_descendants","wrapper_stop_signal"]}
new_nodes={n.name:ast.get_source_segment(raw.decode(),n) for n in tree.body if isinstance(n,ast.FunctionDef)}
preserved=[]
for filename,functions in old_specs.items():
    original=(ROOT/"inputs"/filename).read_text()
    nodes={n.name:ast.get_source_segment(original,n) for n in ast.parse(original).body if isinstance(n,ast.FunctionDef)}
    for name in functions:
        assert nodes[name]==new_nodes[name],name
        preserved.append({"name":name,"source":filename,"bytes":len(nodes[name].encode()),
                          "identity":namespace["identity"](nodes[name].encode())})
# Read original binaries only; dynamic tables are data, no loader or tool invocation.
namespace["LIBRARY_IDS"]=cfg["libraries"]
library_nodes={}
for name,expected in cfg["libraries"].items():
    encoded=(ROOT/"data/transport"/(name+".b64")).read_bytes()
    assert encoded.endswith(b"\n") and b"\n" not in encoded[:-1]
    data=base64.b64decode(encoded[:-1],validate=True)
    assert base64.b64encode(data)+b"\n"==encoded
    assert namespace["identity"](data)==expected
    node=namespace["dynamic_dependencies"](data)
    assert node["soname"]==name
    library_nodes[name]=node
ld_encoded=(ROOT/"data/transport/original-linker.bin.b64").read_bytes()
ld=base64.b64decode(ld_encoded[:-1],validate=True)
assert base64.b64encode(ld)+b"\n"==ld_encoded
assert namespace["identity"](ld)==cfg["files"]["tools/ld.bfd"]["identity"]
library_nodes["ld.bfd"]=namespace["dynamic_dependencies"](ld)
for name,node in library_nodes.items():
    assert set(node["needed"])<=set(cfg["libraries"])
preparer=ROOT/"source/prepare_pmm_bitmap_weight_offline_links.py.in"
ast.parse(preparer.read_bytes())
for relative,row in cfg["files"].items():
    if row["source"]["kind"]=="repository":
        assert namespace["identity"]((ROOT/"data"/relative).read_bytes())==row["identity"]
file_rows={}
for path in sorted(ROOT.rglob("*")):
    assert not path.is_symlink()
    if path.is_file():
        assert path.stat().st_nlink==1 and path.stat().st_size<=64*1024*1024
        file_rows[str(path.relative_to(ROOT))]={"mode":path.stat().st_mode&0o777,**namespace["identity"](path.read_bytes())}

report={"schema":"heptakernel.pmm-weight-offline-link-source-data-check.v1",
        "status":"SAVED_INPUT_AND_INTEGER_DATA_PASS",
        "source":namespace["identity"](raw),"config":namespace["identity"](config.read_bytes()),
        "source_AST":True,"preparer_AST":True,"preserved_original_functions":preserved,
        "original_dynamic_dependency_data":library_nodes,
        "physical_preparation_before_report":{"files":file_rows,"bytes":sum(r["bytes"] for r in file_rows.values())},
        "original_objects":len(raws),"typed_counts":{k:typed[k] for k in ("objects","unique_exports","typed_imports","external_CALLs","whole_metadata")},
        "layouts":layouts,"integer_cases":observations,
        "linker_calls":0,"compiler_calls":0,"native_calls":0,"guest_calls":0,
        "new_image_verified":False,"actual_images":None}
out=ROOT/"data/saved-input-check-final.json"
assert not out.exists()
out.write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
print(json.dumps({"status":report["status"],"report":namespace["identity"](out.read_bytes()),
                  "original_objects":len(raws),"relocations":sum(x["relocations"] for x in layouts),
                  "integer_cases":len(observations),"preserved_functions":len(preserved)},sort_keys=True))
