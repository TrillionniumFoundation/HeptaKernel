function independentBinderRelations(input) {
  const checks=[];
  function check(value,label){checks.push({label,passed:Boolean(value)});if(!value)throw Error(label);}
  const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b), source=input.source, plan=JSON.parse(input.plan);
  const sid=input.identity(source), pid=input.identity(input.plan);
  check(sid.bytes===43619&&sid.git_blob==="ef361223b87ec858c84c84f0f182a45cde917b79"&&sid.sha256==="6a4bebed4488d971880dc5927da15b3ad50291ab1b612e7585c9bf21bc4b11b1","whole final binder identity");
  check(pid.bytes===44032&&pid.git_blob==="33c31f571b0441bc07d076f86946f44c9e68e240"&&pid.sha256==="f2c382700ce62c9b4a754cc8bfb90231e145cadf978796f0b8570eae1f66b58c","whole frozen plan identity");
  check(source.includes('"git_blob": "'+pid.git_blob+'"')&&source.includes('"sha256": "'+pid.sha256+'"')&&source.includes('"bytes": 44032'),"whole plan pins embedded");
  const exported={},previous=new Set(),originals=[];let bytes=0,functions=0,classes=0,groups=0,edges=0,attributes=0;
  for(const m of plan.modules){
    const raw=input.sources[m.role],id=input.identity(raw),names=[];
    check(["bytes","sha256","git_blob"].every(k=>id[k]===m.source[k])&&m.source.mode==="100644","full original identity: "+m.role);
    originals.push({role:m.role,path:m.source.path,...id});bytes+=id.bytes;
    check(m.select.functions.every(x=>(raw.match(new RegExp("^def "+x.name+"\\(","gm"))||[]).length===1),"one textual direct function per selector: "+m.role);
    check(m.select.classes.every(x=>(raw.match(new RegExp("^class "+x.name+"(?:\\(|:)","gm"))||[]).length===1&&x.include_decorators),"one textual whole class per selector: "+m.role);
    check(m.select.assignment_target_groups.every(g=>(raw.match(new RegExp("^"+g.join("\\s*,\\s*")+"\\s*=(?!=)","gm"))||[]).length===1),"one textual atomic assignment per group: "+m.role);
    check((raw.match(/^from __future__ import annotations$/gm)||[]).length===Number(m.future_annotations),"original future flag: "+m.role);
    names.push(...m.select.functions.map(x=>x.name),...m.select.classes.map(x=>x.name),...m.select.assignment_target_groups.flat());
    functions+=m.select.functions.length;classes+=m.select.classes.length;groups+=m.select.assignment_target_groups.length;
    let bound=true;
    for(const b of Object.values(m.bindings)){
      const dep=typeof b==="string"?b.split(".")[0]:b.module;
      const attrs=typeof b==="string"?[b.split(".")[1]]:b.only;
      bound=bound&&previous.has(dep)&&attrs.every(n=>exported[dep].has(n));edges++;attributes+=attrs.length;
    }
    check(bound,"all dependencies resolve to prior selected or injected names: "+m.role);
    exported[m.role]=new Set([...names,...Object.keys(m.bindings),"__file__"]);previous.add(m.role);
  }
  check(previous.size===22&&bytes===349033&&functions===63&&classes===9&&groups===43&&edges===42&&attributes===76,"complete source/declaration/edge totals");
  check(same(plan.modules.map(m=>m.role),plan.binding_order),"complete fixed topological order");
  check(same(plan.top_level_exports.map(m=>m.role),["host","raw","model_api","sequence","qualify_process","qualify_frame_fstat","qualify_frame_path_stat","qualify_frame_newfstatat"])&&plan.top_level_exports.every(m=>m.symbols.every(n=>exported[m.role].has(n))),"eight complete preserved interfaces");
  const by=Object.fromEntries(plan.modules.map(m=>[m.role,m]));
  check(by.host.bindings.Model==="seek_model.Model"&&by.model_api.bindings.OriginalModel==="otrunc_model.Model","distinct original host and dispatcher lineage");
  check(!by.path_model.select.classes.length&&!by.path_model.select.functions.some(x=>["request","fixture","cases"].includes(x.name)),"extra pathname Case and generators excluded");
  check(by.component.select.classes[0].name==="Case"&&input.sources.component.includes("@dataclass(frozen=True)\nclass Case:"),"original frozen Case retained");
  check(same(plan.fixed_oracle.source,by.component.source)&&by.component.source.bytes===41429&&by.component.source.git_blob==="09558b664d4076c8f7267a81b71b581d37d0e3a3","one complete original component oracle");
  check(input.sources.qualify_frame_newfstatat.includes("Path(component.__file__).resolve()")&&input.sources.qualify_frame_newfstatat.includes("data = path.read_bytes()")&&input.sources.qualify_frame_newfstatat.includes(by.component.source.sha256),"original oracle expression and whole-source hash");
  const a='            "original_project_module_imports": 0, "native_library_loads": 0,\n            "compiler_subject_calls": 0, "native_subject_calls": 0, "guest_boots": 0,';
  const b='            "original_project_module_imports": 0, "subject_library_loads_by_binder": 0,\n            "compiler_subject_calls_by_binder": 0, "native_subject_calls_by_binder": 0,\n            "guest_boots_by_binder": 0,';
  check(input.original.split(a).length===2&&source.split(b).length===2,"unique exact receipt-scope block");
  check(input.original.replace(a,b)===source,"whole forward initial-to-final source transformation");
  check(source.replace(b,a)===input.original,"whole inverse final-to-initial source transformation");
  const relations=[
    ["complete source reads before declarations",['sources[role], source_rows[role] = self._remember(','all complete original sources read before any declaration execution']],
    ["all AST/global closures prepared before execution",['prepared[role] = select_unit(','all_selected_AST_and_global_closures_checked_before_definition_execution']],
    ["original AST nodes retained",['selected.append(node)','unit = ast.Module(body=selected, type_ignores=[])']],
    ["original future/assertion semantics",['compile(unit, filename, "exec", flags=flags, dont_inherit=True, optimize=0)','not sys.flags.optimize and __debug__']],
    ["definition headers and Case decorator constrained",['function_header(node, specification["future_annotations"])','decorator.keywords[0].value.value is True']],
    ["original bounded DIRTY expression",['original bounded 4096-byte DIRTY data expression','ast.literal_eval(page[0].value) == (0x600000, 4096, 144)']],
    ["model AST import/capability refusal",['ast.Import, ast.ImportFrom','node.attr not in FORBIDDEN_ATTRIBUTES']],
    ["nested global closure checked",['symtable.symtable(text, filename, "exec")','pending.extend(current.get_children())','name in allowed']],
    ["signed64 adapter pure arithmetic",['bits = operator.index(value) & ((1 << 64) - 1)','self.value = bits if bits < 1 << 63 else bits - (1 << 64)']],
    ["fixed original source snapshot adapter",['type(value) is str and value == oracle_path','return OracleSnapshotPath(oracle_path, oracle_raw)','return self._raw']],
    ["whole source custody and EOF",['before.st_nlink == 1','stat.S_IMODE(before.st_mode) == 0o644','os.read(fd, 1) == b""']],
    ["all24 inputs independently reread",['raw == snapshot["raw"] and row == snapshot["row"]','len(rows) == 24']],
    ["private registration and original super cells",['sys.modules[name] = module','cells["__class__"].cell_contents is value']],
    ["fresh role dict only inside active context",['return dict(self._models)','self._state == "ACTIVE", "models are available only inside the active binding context"']],
    ["once-only entry and copied receipt",['self._state == "NEW", "a model binding context is entered once"','return json_copy(self._receipt)']],
    ["readback before and after use",['self._verify_inputs("post_binding")','self._verify_inputs("pre_cleanup")']],
    ["exact owned module cleanup",['if sys.modules.get(name) is module:\n                del sys.modules[name]','foreign entries were not removed']],
    ["primary failure retained",['if "first_failure" not in self._receipt:','error.add_note("model binding close also failed: "']],
    ["owner callback and native scope explicit",['"caller_callbacks_and_model_runs_not_evidenced_by_binding": True','"runtime_qualified": False','"full_linux_acceptance": "HOLD"']]
  ];
  for(const [label,parts]of relations)check(parts.every(p=>source.includes(p)),label);
  check(source.indexOf('prepared[role] = select_unit(')<source.indexOf('exec(selected["code"], namespace, namespace)'),"closure preparation precedes declaration exec site");
  check((source.match(/\bexec\(/g)||[]).length===1&&(source.match(/\bcompile\(/g)||[]).length===1,"sole selected-AST compile and declaration exec sites");
  check(!source.split("\n").filter(x=>/^import |^from \S+ import /.test(x)).some(x=>/\b(ctypes|subprocess|mmap)\b/.test(x)),"no subject/process module imports");
  return{schema:"heptakernel.ordinary32-model-binder-independent-relations.v1",status:"SOURCE_TEXT_AND_IDENTITY_RELATIONS_PASS",checks,check_count:checks.length,source:sid,plan:pid,original_source_rows:originals,totals:{source_files:22,source_bytes:bytes,functions,classes,assignment_groups:groups,edges,attributes},execution_scope:{javascript_source_and_json_checks:true,python_AST_parses:0,python_compiles:0,python_bindings:0,model_calls:0,native_subject_calls:0,guest_boots:0},limitations:["Textual declaration checks are not Python parsing.","No fixed model function, constructor, generator or qualifier was executed.","Controller ownership, callbacks, limits and original terminal evidence require separate qualification."]};
}
