import os,stat,json,hashlib,ast,re
pins=json.loads("{\"old_source\":{\"path\":\"/tmp/heptakernel-8180-f10-saved-review-k-01/read_f10_full_caller_saved_v2.py\",\"bytes\":121826,\"sha256\":\"813a6a4bc3b62ddc2c5ab4ac8da45455430cebeca616062b21612b9b16bd786a\",\"git_blob\":\"20be031d2ec76cb4998b1330348515f2c1c25a0b\"},\"new_source\":{\"path\":\"/tmp/heptakernel-8180-f10-saved-review-k-01/read_f10_full_caller_saved_v3.py\",\"bytes\":123253,\"sha256\":\"eb2f388d3b3f5a76d7db8935717d4bd3f6b8bc55103310389e9c1192dde2da37\",\"git_blob\":\"a17d9ae0d67532b576e817a85cb5db10d8fe6d66\"},\"old_recipe\":{\"path\":\"/tmp/heptakernel-8180-f10-saved-review-k-01/frozen-new-recipe-02.json\",\"bytes\":16238,\"sha256\":\"11bdc4f9f38caa0872e8fd06c61c7d2bb2ffb5d64ce237bdbc01dcf4175116f5\",\"git_blob\":\"018575e34e5a652bb6337a49d62d40cdcfb4b0a2\"},\"new_recipe\":{\"path\":\"/tmp/heptakernel-8180-f10-saved-review-k-01/frozen-new-recipe-03.json\",\"bytes\":17503,\"sha256\":\"c1f8a8dda84c59016b11b51333f9286847047cc6b89a0fafe40ced5ef7af747a\",\"git_blob\":\"40b212a18806fa31c0d121f84ef2b4c6f5378b83\"},\"old_failure\":{\"path\":\"/tmp/heptakernel-8180-f10-saved-review-k-01/data-02/failure.json\",\"bytes\":33771,\"sha256\":\"07577993b25b2fded25e525918f479460f9c0414e9d9d0c8acc47167b5e6e161\",\"git_blob\":\"975e3e40af5b558c5d00145521b73a7259ebd3be\"},\"first_failure\":{\"path\":\"/tmp/heptakernel-8180-f10-saved-review-k-01/data-01/failure.json\",\"bytes\":33757,\"sha256\":\"6f89f4541f8653d8c76814cbab80b979c576c8c924e99bb5187f479fb89d4d80\",\"git_blob\":\"10c12fd03df5962874de6927943ff202d225eeb0\"}}")
edits=json.loads("[{\"reason\":\"third immutable output generation\",\"before\":\"OUTPUT = BASE / \\\"data-02\\\"\",\"after\":\"OUTPUT = BASE / \\\"data-03\\\"\"},{\"reason\":\"strictly distinguish six fixed address-only LEAs from all real 64-bit reads/writes\",\"before\":\"            elif kind==\\\"memory\\\":\\n                need(operand[\\\"width\\\"]==64 and operand[\\\"address_width\\\"]==64 and operand[\\\"segment\\\"]==\\\"default\\\"\\n                     and operand[\\\"base\\\"] in (\\\"rax\\\",\\\"rcx\\\",\\\"rdx\\\",\\\"rdi\\\",\\\"rsi\\\",\\\"rbp\\\",\\\"rsp\\\")\\n                     and operand[\\\"index\\\"] is None and operand[\\\"scale\\\"]==1\\n                     and type(operand[\\\"displacement\\\"]) is int and operand[\\\"rip_next_offset\\\"] is None\\n                     and operand[\\\"rip_relative_target\\\"] is None,\\\"exact qword unindexed memory metadata\\\")\",\"after\":\"            elif kind==\\\"memory\\\":\\n                if row[\\\"mnemonic\\\"]==\\\"lea\\\":\\n                    address_sites={\\n                        27033:(\\\"rdi\\\",-1808,\\\"488dbdf0f8ffff\\\"),\\n                        27040:(\\\"rsi\\\",-1296,\\\"488db5f0faffff\\\"),\\n                        27390:(\\\"rdi\\\",-1808,\\\"488dbdf0f8ffff\\\"),\\n                        27397:(\\\"rsi\\\",-1296,\\\"488db5f0faffff\\\"),\\n                        27516:(\\\"rdi\\\",-1808,\\\"488dbdf0f8ffff\\\"),\\n                        27523:(\\\"rsi\\\",-1296,\\\"488db5f0faffff\\\")}\\n                    need(pc in address_sites and len(row[\\\"operands\\\"])==2\\n                         and operand is row[\\\"operands\\\"][1],\\\"only six complete fixed LEA address operands\\\")\\n                    parent,displacement,raw_hex=address_sites[pc]\\n                    dest=row[\\\"operands\\\"][0]\\n                    need(row[\\\"raw_hex\\\"]==raw_hex and dest[\\\"kind\\\"]==\\\"register\\\"\\n                         and dest[\\\"parent\\\"]==parent and dest[\\\"width\\\"]==64\\n                         and dest[\\\"bit_offset\\\"]==0 and dest[\\\"access\\\"]==\\\"write\\\"\\n                         and operand[\\\"width\\\"] is None and operand[\\\"access\\\"]==\\\"address\\\"\\n                         and operand[\\\"base\\\"]==\\\"rbp\\\" and operand[\\\"displacement\\\"]==displacement,\\n                         \\\"exact address-only LEA encoding and 64-bit destination; no dereference width\\\")\\n                else:\\n                    need(operand[\\\"width\\\"]==64 and operand[\\\"access\\\"] in (\\\"read\\\",\\\"write\\\"),\\n                         \\\"every actual memory read or write is a qword access\\\")\\n                need(operand[\\\"address_width\\\"]==64 and operand[\\\"segment\\\"]==\\\"default\\\"\\n                     and operand[\\\"base\\\"] in (\\\"rax\\\",\\\"rcx\\\",\\\"rdx\\\",\\\"rdi\\\",\\\"rsi\\\",\\\"rbp\\\",\\\"rsp\\\")\\n                     and operand[\\\"index\\\"] is None and operand[\\\"scale\\\"]==1\\n                     and type(operand[\\\"displacement\\\"]) is int and operand[\\\"rip_next_offset\\\"] is None\\n                     and operand[\\\"rip_relative_target\\\"] is None,\\\"exact unindexed memory-address metadata\\\")\"},{\"reason\":\"new method identity separate from both failed versions\",\"before\":\"    source_path=BASE/\\\"read_f10_full_caller_saved_v2.py\\\"\",\"after\":\"    source_path=BASE/\\\"read_f10_full_caller_saved_v3.py\\\"\"}]")
root="/tmp/heptakernel-8180-f10-saved-review-k-01"
def identity(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
def sm(s):return {k:str(getattr(s,k)) for k in ("st_dev","st_ino","st_mode","st_size","st_nlink","st_mtime_ns","st_ctime_ns")}
def read(pin,bound=4194304,mode=0o600):
 p=pin["path"];assert not os.path.islink(p)
 with open(p,"rb") as f:
  a=os.fstat(f.fileno());assert stat.S_ISREG(a.st_mode) and stat.S_IMODE(a.st_mode)==mode and a.st_size<=bound
  b=f.read(bound+1);z=os.fstat(f.fileno())
 assert sm(a)==sm(z)==sm(os.stat(p))
 ident=identity(b);assert all(ident[k]==pin[k] for k in ident)
 return b,{**ident,"path":p,"stat":sm(z)}
for role in ("new_source","new_recipe"):os.chmod(pins[role]["path"],0o600)
raw={};initial={}
for role,pin in pins.items():raw[role],initial[role]=read(pin)
before=raw["old_source"].decode("ascii");after=raw["new_source"].decode("ascii")
forward=before
for edit in edits:
 assert forward.count(edit["before"])==1
 forward=forward.replace(edit["before"],edit["after"],1)
assert forward==after
reverse=after
for edit in reversed(edits):
 assert reverse.count(edit["after"])==1
 reverse=reverse.replace(edit["after"],edit["before"],1)
assert reverse==before
old_tree=ast.parse(before);new_tree=ast.parse(after)
def defs(tree,text):
 lines=text.splitlines(keepends=True)
 return {n.name:("".join(lines[n.lineno-1:n.end_lineno]),n) for n in tree.body if isinstance(n,(ast.FunctionDef,ast.ClassDef))}
old_defs=defs(old_tree,before);new_defs=defs(new_tree,after)
assert set(old_defs)==set(new_defs) and len(old_defs)==51
changed=[n for n in old_defs if old_defs[n][0]!=new_defs[n][0]]
assert changed==["raw_graph","main"]
def fixed(tree):
 n=next(n for n in tree.body if isinstance(n,ast.Assign) and len(n.targets)==1 and isinstance(n.targets[0],ast.Name) and n.targets[0].id=="FIXED")
 assert isinstance(n.value,ast.Call) and len(n.value.args)==1 and isinstance(n.value.args[0],ast.Constant) and isinstance(n.value.args[0].value,str)
 return json.loads(n.value.args[0].value)
f1=fixed(old_tree);f2=fixed(new_tree);assert f1==f2 and len(f2)==25
r1=json.loads(raw["old_recipe"]);r2=json.loads(raw["new_recipe"]);assert r1["fixed_inputs"]==r2["fixed_inputs"]==f2
assert r1["bounds"]==r2["bounds"] and r1["immutable_originals"]==r2["immutable_originals"]
assert r2["method"]==pins["new_source"] and r2["input_bytes"]==5746771 and r2["source_and_input_bytes"]==5870024
sourcepin=f2["source"];source,source_receipt=read(sourcepin);text=source.decode("ascii")
def pattern_literal(tree):
 fn=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=="source_join")
 n=next(n for n in fn.body if isinstance(n,ast.Assign) and len(n.targets)==1 and isinstance(n.targets[0],ast.Name) and n.targets[0].id=="pattern")
 assert isinstance(n.value,ast.Call) and isinstance(n.value.args[0],ast.Constant)
 return n.value.args[0].value
old_pattern=pattern_literal(old_tree);new_pattern=pattern_literal(new_tree)
old_matches={m[1]:m for m in re.finditer(old_pattern,text,re.M)}
new_matches={m[1]:m for m in re.finditer(new_pattern,text,re.M)}
assert old_pattern==new_pattern and len(old_matches)==len(new_matches)==32 and set(new_matches)==set(old_matches)
for name,m in old_matches.items():assert m[0]==new_matches[name][0] and m.span()==new_matches[name].span()
assert new_matches["f33"][5]=="b0" and new_matches["f33"].start()==73858
assert new_matches["f10"].start()==30968 and len(new_matches["f10"][0])==2168 and identity(new_matches["f10"][0].encode())["git_blob"]=="387f0dac2588676c318e9761d266f2eb48bfa1ca"
ordered=sorted(new_matches.values(),key=lambda m:m.start())
assert len({m[1] for m in ordered})==32 and all(ordered[i].end()<=ordered[i+1].start() for i in range(31))
decoder_raw,decoder_receipt=read(f2["decoder"])
decoder=json.loads(decoder_raw);assert len(decoder["instructions"])==400
address_sites={27033:("rdi",-1808,"488dbdf0f8ffff"),27040:("rsi",-1296,"488db5f0faffff"),27390:("rdi",-1808,"488dbdf0f8ffff"),27397:("rsi",-1296,"488db5f0faffff"),27516:("rdi",-1808,"488dbdf0f8ffff"),27523:("rsi",-1296,"488db5f0faffff")}
memory_counts={"read":0,"write":0,"address":0};address_records=[]
for row in decoder["instructions"]:
 for operand in row["operands"]:
  if operand["kind"]!="memory":continue
  assert operand["address_width"]==64 and operand["segment"]=="default" and operand["base"] in ("rax","rcx","rdx","rdi","rsi","rbp","rsp")
  assert operand["index"] is None and operand["scale"]==1 and type(operand["displacement"]) is int and operand["rip_next_offset"] is None and operand["rip_relative_target"] is None
  if operand["access"]=="address":
   assert row["mnemonic"]=="lea" and row["text_offset"] in address_sites and len(row["operands"])==2 and operand is row["operands"][1]
   dest=row["operands"][0];parent,displacement,raw_hex=address_sites[row["text_offset"]]
   assert operand["width"] is None and operand["base"]=="rbp" and operand["displacement"]==displacement and row["raw_hex"]==raw_hex
   assert dest["kind"]=="register" and dest["parent"]==parent and dest["width"]==64 and dest["bit_offset"]==0 and dest["access"]=="write"
   address_records.append({"offset":row["text_offset"],"raw_hex":raw_hex,"destination":dest,"address":operand})
  else:
   assert row["mnemonic"]!="lea" and operand["access"] in ("read","write") and operand["width"]==64
  memory_counts[operand["access"]]+=1
assert memory_counts=={"read":161,"write":142,"address":6} and {r["offset"] for r in address_records}==set(address_sites)
data_before={}
data_after={}
for role,pin in f2.items():_,data_before[role]=read(pin)
data_before["new_method"]=initial["new_source"]
data_before["new_recipe"]=initial["new_recipe"]
for role,pin in {**f2,"new_method":pins["new_source"],"new_recipe":pins["new_recipe"]}.items():
 _,data_after[role]=read(pin)
assert data_before==data_after and len(data_after)==27
hosts=[]
for pin in r2["runtime_files"]:
 p=pin["path"];resolved=os.path.realpath(p);assert resolved==pin["resolved"] and os.access(p,os.X_OK)
 b,receipt=read({**pin,"path":resolved},67108864,0o755);hosts.append({**receipt,"requested_path":p})
for p in r2["fresh_paths"]:assert not os.path.lexists(p),p
for role,pin in pins.items():
 _,final=read(pin);assert final==initial[role]
assert sorted(os.listdir(root+"/data-01"))==sorted(os.listdir(root+"/data-02"))==["failure.json"]
expr={"schema":"heptakernel.f10-independent-reader-revision-three-static-preparation.v1","status":"THREE_EXACT_REPLACEMENTS_AST_AND_ALL_NEW_PREPARATION_PINS_PASS_NO_READER_CALL",
 "source_before":identity(raw["old_source"]),"source_after":identity(raw["new_source"]),"recipe_before":identity(raw["old_recipe"]),"recipe_after":identity(raw["new_recipe"]),
 "exact_source_edits":edits,"forward_reverse_whole_bytes_equal":True,"AST_only":True,"top_level_declarations":51,"changed_definitions":changed,
 "unchanged_definitions":[{"name":n,**identity(old_defs[n][0].encode())} for n in old_defs if n not in changed],
 "fixed_25_inputs_and_bounds_unchanged":True,"header_literal_data_check":{"old_matches":32,"new_matches":32,"entry_pattern_unchanged":True,"all_complete_functions_unchanged":True,"f10_extent_and_identity_unchanged":True},
 "memory_metadata_saved_data_check":{"whole_decoder":decoder_receipt,"instructions":400,"counts":memory_counts,"six_exact_address_records":address_records,"schema_predicates_only_no_reader_call":True},
 "whole_before":data_before,"whole_after":data_after,"whole_file_count":27,"whole_bytes":sum(x["bytes"] for x in data_after.values()),
 "old_source_recipe_failure_before_after":initial,"host_files":hosts,"fresh_paths_absent":r2["fresh_paths"],
 "old_failure_unchanged":True,"new_revision_reader_calls":0,"failed_version_reexecutions":0,"old_author_decoder_interface_target_calls":0}
out=(json.dumps(expr,sort_keys=True,indent=2)+"\n").encode()
path=root+"/revision-03-static-preparation.json"
fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
with os.fdopen(fd,"wb") as f:f.write(out)
with open(path,"rb") as f:assert f.read()==out
print(out.decode(),end="")
