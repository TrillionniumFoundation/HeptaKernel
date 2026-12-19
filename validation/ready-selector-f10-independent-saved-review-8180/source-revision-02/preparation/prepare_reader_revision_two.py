import os,stat,json,hashlib,ast,re
pins=json.loads("{\"old_source\":{\"path\":\"/tmp/heptakernel-8180-f10-saved-review-k-01/read_f10_full_caller_saved.py\",\"bytes\":121808,\"sha256\":\"54709a4ce4fc3292913a6378b3c009e76c623253982a35ad5f3aa93d418fde49\",\"git_blob\":\"142acfd6e2a1c250bf257001e36a058580bb7137\"},\"new_source\":{\"path\":\"/tmp/heptakernel-8180-f10-saved-review-k-01/read_f10_full_caller_saved_v2.py\",\"bytes\":121826,\"sha256\":\"813a6a4bc3b62ddc2c5ab4ac8da45455430cebeca616062b21612b9b16bd786a\",\"git_blob\":\"20be031d2ec76cb4998b1330348515f2c1c25a0b\"},\"old_recipe\":{\"path\":\"/tmp/heptakernel-8180-f10-saved-review-k-01/frozen-new-recipe.json\",\"bytes\":14647,\"sha256\":\"809e7e98693fbec730882e433a3a2da39ab478595d0c14474f4bf71129b6ca6b\",\"git_blob\":\"a2750c0e6cad4d642117a58708a139a8224d76f6\"},\"new_recipe\":{\"path\":\"/tmp/heptakernel-8180-f10-saved-review-k-01/frozen-new-recipe-02.json\",\"bytes\":16238,\"sha256\":\"11bdc4f9f38caa0872e8fd06c61c7d2bb2ffb5d64ce237bdbc01dcf4175116f5\",\"git_blob\":\"018575e34e5a652bb6337a49d62d40cdcfb4b0a2\"},\"old_failure\":{\"path\":\"/tmp/heptakernel-8180-f10-saved-review-k-01/data-01/failure.json\",\"bytes\":33757,\"sha256\":\"6f89f4541f8653d8c76814cbab80b979c576c8c924e99bb5187f479fb89d4d80\",\"git_blob\":\"10c12fd03df5962874de6927943ff202d225eeb0\"}}")
edits=json.loads("[{\"reason\":\"new exclusive output generation\",\"before\":\"OUTPUT = BASE / \\\"data-01\\\"\",\"after\":\"OUTPUT = BASE / \\\"data-02\\\"\"},{\"reason\":\"complete HIA entry identifier permits existing b0 while preserving all 32-function and f10 extent checks\",\"before\":\"    pattern=re.compile(r\\\"^fn (f[0-9]+)\\\\(([^\\\\n)]*)\\\\) -> \\\\((u64|u32)\\\\) effects\\\\(([^\\\\n)]*)\\\\) entry\\\\(([a-z_]+)\\\\)\\\\n(?:(?!^end$).*\\\\n)*?end\\\\n\\\",re.M)\",\"after\":\"    pattern=re.compile(r\\\"^fn (f[0-9]+)\\\\(([^\\\\n)]*)\\\\) -> \\\\((u64|u32)\\\\) effects\\\\(([^\\\\n)]*)\\\\) entry\\\\(([A-Za-z_][A-Za-z_0-9]*)\\\\)\\\\n(?:(?!^end$).*\\\\n)*?end\\\\n\\\",re.M)\"},{\"reason\":\"new immutable method file; failed version never reentered\",\"before\":\"    source_path=BASE/\\\"read_f10_full_caller_saved.py\\\"\",\"after\":\"    source_path=BASE/\\\"read_f10_full_caller_saved_v2.py\\\"\"}]")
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
assert changed==["source_join","main"]
def fixed(tree):
 n=next(n for n in tree.body if isinstance(n,ast.Assign) and len(n.targets)==1 and isinstance(n.targets[0],ast.Name) and n.targets[0].id=="FIXED")
 assert isinstance(n.value,ast.Call) and len(n.value.args)==1 and isinstance(n.value.args[0],ast.Constant) and isinstance(n.value.args[0].value,str)
 return json.loads(n.value.args[0].value)
f1=fixed(old_tree);f2=fixed(new_tree);assert f1==f2 and len(f2)==25
r1=json.loads(raw["old_recipe"]);r2=json.loads(raw["new_recipe"]);assert r1["fixed_inputs"]==r2["fixed_inputs"]==f2
assert r1["bounds"]==r2["bounds"] and r1["immutable_originals"]==r2["immutable_originals"]
assert r2["method"]==pins["new_source"] and r2["input_bytes"]==5746771 and r2["source_and_input_bytes"]==5868597
sourcepin=f2["source"];source,source_receipt=read(sourcepin);text=source.decode("ascii")
def pattern_literal(tree):
 fn=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=="source_join")
 n=next(n for n in fn.body if isinstance(n,ast.Assign) and len(n.targets)==1 and isinstance(n.targets[0],ast.Name) and n.targets[0].id=="pattern")
 assert isinstance(n.value,ast.Call) and isinstance(n.value.args[0],ast.Constant)
 return n.value.args[0].value
old_pattern=pattern_literal(old_tree);new_pattern=pattern_literal(new_tree)
old_matches={m[1]:m for m in re.finditer(old_pattern,text,re.M)}
new_matches={m[1]:m for m in re.finditer(new_pattern,text,re.M)}
assert len(old_matches)==31 and len(new_matches)==32 and set(new_matches)-set(old_matches)=={"f33"}
for name,m in old_matches.items():assert m[0]==new_matches[name][0] and m.span()==new_matches[name].span()
assert new_matches["f33"][5]=="b0" and new_matches["f33"].start()==73858
assert new_matches["f10"].start()==30968 and len(new_matches["f10"][0])==2168 and identity(new_matches["f10"][0].encode())["git_blob"]=="387f0dac2588676c318e9761d266f2eb48bfa1ca"
ordered=sorted(new_matches.values(),key=lambda m:m.start())
assert len({m[1] for m in ordered})==32 and all(ordered[i].end()<=ordered[i+1].start() for i in range(31))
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
assert sorted(os.listdir(root+"/data-01"))==["failure.json"]
expr={"schema":"heptakernel.f10-independent-reader-revision-two-static-preparation.v1","status":"THREE_EXACT_REPLACEMENTS_AST_AND_ALL_NEW_PREPARATION_PINS_PASS_NO_READER_CALL",
 "source_before":identity(raw["old_source"]),"source_after":identity(raw["new_source"]),"recipe_before":identity(raw["old_recipe"]),"recipe_after":identity(raw["new_recipe"]),
 "exact_source_edits":edits,"forward_reverse_whole_bytes_equal":True,"AST_only":True,"top_level_declarations":51,"changed_definitions":changed,
 "unchanged_definitions":[{"name":n,**identity(old_defs[n][0].encode())} for n in old_defs if n not in changed],
 "fixed_25_inputs_and_bounds_unchanged":True,"header_literal_data_check":{"old_matches":31,"new_matches":32,"only_added_function":"f33","entry":"b0","offset":73858,"body":identity(new_matches["f33"][0].encode()),"old_31_complete_function_bytes_unchanged":True,"f10_extent_and_identity_unchanged":True},
 "whole_before":data_before,"whole_after":data_after,"whole_file_count":27,"whole_bytes":sum(x["bytes"] for x in data_after.values()),
 "old_source_recipe_failure_before_after":initial,"host_files":hosts,"fresh_paths_absent":r2["fresh_paths"],
 "old_failure_unchanged":True,"new_revision_reader_calls":0,"failed_version_reexecutions":0,"old_author_decoder_interface_target_calls":0}
out=(json.dumps(expr,sort_keys=True,indent=2)+"\n").encode()
path=root+"/revision-02-static-preparation.json"
fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
with os.fdopen(fd,"wb") as f:f.write(out)
with open(path,"rb") as f:assert f.read()==out
print(out.decode(),end="")
