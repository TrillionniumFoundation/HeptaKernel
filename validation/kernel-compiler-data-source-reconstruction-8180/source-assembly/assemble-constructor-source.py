#!/usr/bin/env python3
"""Assemble a new source file from reviewed text; do not execute it."""
from pathlib import Path
import ast, hashlib, json, textwrap, re, os
ROOT=Path("/tmp/heptakernel-8180-compiler-reconstruction-k-01")
PACKET=Path("/workspace/scratch/8180d1087e74/source-review-02/ready-claim-old-compiler-custody-k-01/publication/validation/x86-ready-claim-kernel-compiler-custody-8180")
INV=json.loads((PACKET/"input-manifest.json").read_text())
def ident(b):
 return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
sources={};pins={}
for row in INV["source_files"]:
 if row["role"]!="generation-source":continue
 raw=(PACKET/row["relative"]).read_bytes()
 if ident(raw)!={k:row[k] for k in ("bytes","sha256","git_blob")}:raise ValueError(row["path"])
 sources[row["path"]]=raw.decode("utf-8")
 pins[row["path"]]={k:row[k] for k in ("bytes","sha256","git_blob")}
if len(pins)!=22:raise ValueError("closure")
relations=[];parts=[]
def node_text(path,node):
 return textwrap.dedent("".join(sources[path].splitlines(keepends=True)[node.lineno-1:node.end_lineno])).rstrip()+"\n"
def outer(path,name):
 hits=[n for n in ast.parse(sources[path]).body if isinstance(n,(ast.FunctionDef,ast.ClassDef)) and n.name==name]
 if len(hits)!=1:raise ValueError((path,name))
 return node_text(path,hits[0])
def once(text,before,after):
 if text.count(before)!=1:raise ValueError(("one replacement",before,text.count(before)))
 return text.replace(before,after)
def copied(path,name,changes=(),regex_changes=(),new_name=None):
 old=outer(path,name);new=old;edits=[]
 for before,after in changes:
  new=once(new,before,after);edits.append({"before":before,"after":after})
 for pattern,repl,count in regex_changes:
  new,n=re.subn(pattern,repl,new)
  if n!=count:raise ValueError(("regex",name,pattern,n,count))
  edits.append({"regex":pattern,"replacement":repl,"count":n})
 if new_name is not None:
  new=once(new,"def "+name+"(","def "+new_name+"(")
  edits.append({"before":"def "+name+"(","after":"def "+new_name+"("})
 relations.append({"path":path,"definition":name,"input":ident(old.encode()),"output":ident(new.encode()),"edits":edits})
 parts.append(new)
 return new
front=(ROOT/"front.txt").read_text()
front=once(front,'WIRE_HEADER = "hia-asm.v1"\n','WIRE_HEADER = "hia-asm.v1"\nPROFILE = "hepta.hia.program.kernel-tlb.v1"\n')
parts.extend([front,"PINNED_FILES = "+repr(pins)+"\n"])
machine="hepta/hia_machine_x64.py"
for name in ("_reg","_s32","_condition"):copied(machine,name)
code_node=next(n for n in ast.parse(sources[machine]).body if isinstance(n,ast.ClassDef) and n.name=="Code")
methods=("__init__","_reg","emit","_rr","_mem","label","_branch","jmp","jcc","call","mov_rr","mov_imm","load","store","test","alu_imm","push","pop","ret","leave","ud2","finalize")
class_parts=["class DataCode:\n"]
for name in methods:
 node=next(n for n in code_node.body if isinstance(n,ast.FunctionDef) and n.name==name)
 old=node_text(machine,node);class_parts.append(textwrap.indent(old,"    "))
 relations.append({"path":machine,"definition":"Code."+name,"input":ident(old.encode()),"output":ident(old.encode()),"edits":[],"selection":"new DataCode method; original __new__ excluded"})
parts.append("\n".join(class_parts))
chain="tools/hia_selfhost_chain_elf.py"
for before,after in [("_push","chain_push_data"),("_pop","chain_pop_data"),("_drop","chain_drop_data"),("_head","chain_head_data"),("_is_empty","chain_is_empty_data")]:
 copied(chain,before,changes=[("c = Code()","c = DataCode()")],new_name=after)
copied(chain,"_fragment",new_name="chain_fragment_data")
copied("tools/hia_selfhost_names.py","_reserved_source",new_name="reserved_source_data")
copied("tools/hia_selfhost_exports.py","_hooks",new_name="export_hooks_data")
copied("tools/hia_selfhost_cli.py","_bytes",new_name="cli_bytes_data")
copied("tools/hia_selfhost_cli.py","_header",regex_changes=[(r"\b_bytes\(","cli_bytes_data(",1)],new_name="cli_header_data")
copied("tools/hia_selfhost_keywords.py","keyword_source",new_name="keyword_source_data")
effect=outer("tools/hia_selfhost_effects.py","source")
copied("tools/hia_selfhost_effects.py","source",changes=[
 ("def source(words):","def effect_source_data(words, source_literal, operation_effects):"),
 ('return SOURCE + "\\n" + "\\n".join(lines) + "\\n"','return source_literal + "\\n" + "\\n".join(lines) + "\\n"')],
 regex_changes=[(r"\bOPERATION_EFFECTS\b","operation_effects",effect.count("OPERATION_EFFECTS"))])
gen="tools/generate_hia_selfhost.py"
copied(gen,"source_program",changes=[
 ("def source_program():","def source_program_data(source, words, constants):\n    VBASE = constants['VBASE']\n    CAPBASE = constants['CAPBASE']"),
 ("for word in W:","for word in words:"),
 ("text = SOURCE.replace('KEYWORD_FUNCTION', keyword_source(W))","text = source.replace('KEYWORD_FUNCTION', keyword_source_data(words))"),
 ("for k,v in W.items():","for k,v in words.items():"),
 ("str(globals()[key])","str(constants[key])")])
copied(gen,"Builder")
copied(gen,"total_scalar_functions")
copied(gen,"compact_authoring_cfg",changes=[
 ("def compact_authoring_cfg(document):","def compact_data_cfg(document):"),
 ("Both documents pass the ordinary Core verifier.","This data-only transform grants no Core verification."),
 ("    from copy import deepcopy\n",""),
 ("    from hepta.hia_program import verify_program\n",""),
 ("    verify_program(document)\n",""),
 ("    verify_program(result)\n","")])
copied(gen,"_source_function_names")
copied(gen,"document",changes=[
 ("def document(*, compact=True):","def construct_document(authoring):"),
 ("nodes=ast.parse(source_program()).body","nodes=bounded_outer_tree(authoring, 'constructed-authoring').body"),
 ("return (compact_authoring_cfg(doc) if compact else doc), names","return compact_data_cfg(doc), names")])
copied("hepta/hia_agent_assembly.py","_render_parameters")
copied("hepta/hia_agent_assembly.py","_render_assembly_document",new_name="render_construction_data")
for suffix in ("msr","idtr","iretq","tr","kernel_frame","kernel_irq"):
 path="tools/hia_kernel_selfhost_"+suffix+".py";changes=[]
 if suffix=="kernel_frame":changes=[("body = ENCODING[:-2]","body = FRAME_ENCODING[:-2]")]
 if suffix=="kernel_irq":changes=[("range(0,len(ENCODING),8)","range(0,len(IRQ_ENCODING),8)"),("chunk=ENCODING[off:off+8]","chunk=IRQ_ENCODING[off:off+8]")]
 copied(path,"extend_source",changes=changes,new_name="extend_"+suffix+"_data")
q="tools/qualify_hia_kernel_selfhost_invlpg.py"
layout=outer(q,"candidate_layout");changes=[]
for name in ("FBASE","FSTRIDE","BSTRIDE"):
 count=layout.count("gen."+name)
 if count:changes.append((r"\bgen\."+name+r"\b",'BASE_LAYOUT["'+name+'"]',count))
copied(q,"candidate_layout",regex_changes=changes)
copied(q,"replace_once")
candidate=outer(q,"candidate_source")
changes=[
 ("def candidate_source():","def construct_kernel_authoring(base_source, words_in, constants_in):"),
 ("words = dict(gen.W)","words = dict(words_in)"),
 ("source = gen.SOURCE","source = base_source"),
 ("    from tools.hia_selfhost_cli import _bytes\n",""),
 ("msr.WORDS","MSR_WORDS"),("idtr.WORDS","IDTR_WORDS"),
 ("iretq.WORD","IRETQ_WORD"),("tr.WORDS","TR_WORDS"),
 ("kernel_frame.WORD","KERNEL_FRAME_WORD"),("kernel_irq.WORD","KERNEL_IRQ_WORD"),
 ("msr.extend_source","extend_msr_data"),("idtr.extend_source","extend_idtr_data"),
 ("iretq.extend_source","extend_iretq_data"),("tr.extend_source","extend_tr_data"),
 ("kernel_frame.extend_source","extend_kernel_frame_data"),
 ("kernel_irq.extend_source","extend_kernel_irq_data"),
 ("""    with patch.multiple(gen, SOURCE=source, W=words,
                        MAX_INSTRUCTIONS=CANDIDATE_INSTRUCTIONS,
                        MAX_RELOCATIONS=CANDIDATE_RELOCATIONS, **layout):
        document, _ = gen.document()
""",
 """    constants = dict(constants_in)
    constants.update(layout)
    constants["MAX_INSTRUCTIONS"] = CANDIDATE_INSTRUCTIONS
    constants["MAX_RELOCATIONS"] = CANDIDATE_RELOCATIONS
    authoring = source_program_data(source, words, constants)
    document, function_names = construct_document(authoring)
"""),
 ("result = render_assembly(document).encode()","result = render_construction_data(document).encode('utf-8')"),
 ('return result, {"functions": len(functions), "blocks": len(blocks), "ops": ops}',
  'return result, {"functions": len(functions), "blocks": len(blocks), "ops": ops}, source, authoring, document, function_names')]
count=len(re.findall(r"\b_bytes\(",candidate))
copied(q,"candidate_source",changes=changes,regex_changes=[(r"\b_bytes\(","cli_bytes_data(",count)])
parts.append((ROOT/"back.txt").read_text())
final="\n\n".join(p.rstrip()+"\n" for p in parts)
tree=ast.parse(final,filename="reconstruct_ready_kernel_compiler_source.py")
# Static inspection only. Never compile or execute the constructed module.
allowed={"__future__","argparse","ast","copy","hashlib","json","os","pathlib","platform","re","resource","signal","stat","struct","sys","time"}
for node in ast.walk(tree):
 if isinstance(node,ast.Import):
  if any(a.name.split(".")[0] not in allowed for a in node.names):raise ValueError("unlisted import")
 if isinstance(node,ast.ImportFrom):
  if node.level or node.module.split(".")[0] not in allowed:raise ValueError("unlisted import")
 if isinstance(node,ast.Call):
  if isinstance(node.func,ast.Name) and node.func.id in {"eval","exec","compile","__import__","verify_program","render_assembly","assemble_program","Code"}:raise ValueError("forbidden call")
  if isinstance(node.func,ast.Attribute) and node.func.attr in {"__new__","Popen","CDLL","dlopen","fork","vfork","execv","execve","system","popen","mmap"}:raise ValueError("forbidden capability")
data=final.encode()
out=ROOT/"reconstruct_ready_kernel_compiler_source.py"
fd=os.open(out,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
with os.fdopen(fd,"wb") as f:f.write(data)
if out.read_bytes()!=data:raise ValueError("source readback")
report={"schema":"heptakernel.kernel-source-constructor-definition-relations.v1",
 "status":"SOURCE_ASSEMBLED_SYNTAX_PARSED_NOT_EXECUTED","constructor":ident(data),
 "pinned_inputs":pins,"definitions":relations,"copied_definition_count":len(relations),
 "new_constructor_runs":0,"old_project_imports":0,"compiler_calls":0,"native_calls":0,"guest_boots":0}
raw=(json.dumps(report,sort_keys=True,indent=2)+"\n").encode()
rp=ROOT/"source-definition-relations.json"
fd=os.open(rp,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
with os.fdopen(fd,"wb") as f:f.write(raw)
print(json.dumps({"source":str(out),"identity":ident(data),"relations":ident(raw),"definitions":len(relations),"constructor_executions":0},sort_keys=True))
