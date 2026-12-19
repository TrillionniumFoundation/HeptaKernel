function controllerSourceRelations(input) {
  const checks=[],check=(value,label)=>{checks.push({label,passed:Boolean(value)});if(!value)throw Error(label);};
  const source=input.source,actual=input.identity(source);
  check(actual.bytes===41718&&actual.git_blob==="d8128293c66b5c794df8b86f1f5d9280f9176d29"&&actual.sha256==="528be00bd73bfd55b6de5465c4da5e3c216db2e1f82180c3cec160a1beab1cf3","complete final controller identity");
  const replacements=[["native_library_loads","subject_library_loads_by_binder"],["compiler_subject_calls","compiler_subject_calls_by_binder"],["native_subject_calls","native_subject_calls_by_binder"],["guest_boots","guest_boots_by_binder"]];
  let forward=input.original,inverse=source;
  for(const [a,b]of replacements){check(forward.split('"'+a+'"').length===2&&inverse.split('"'+b+'"').length===2,"unique scoped receipt key "+a);forward=forward.replace('"'+a+'"','"'+b+'"');inverse=inverse.replace('"'+b+'"','"'+a+'"');}
  check(forward===source,"complete forward four-key synchronization");
  check(inverse===input.original,"complete inverse four-key synchronization");
  const roles=JSON.parse(source.match(/^ROLES = (\{[\s\S]*?^\})/m)[1]),limits=JSON.parse(source.match(/^LIMITS = (\{[\s\S]*?^\})/m)[1]);
  check(Object.keys(roles).length===27,"27 exact pinned source roles");
  check(Object.keys(roles).filter(k=>k.startsWith("model_")).length===22,"22 original model source roles");
  check(input.plan.modules.every(m=>roles["model_"+m.role]===m.source.path),"all source role paths join fixed closure");
  check(limits.wall_seconds===120&&limits.work_seconds===105&&limits.retention_seconds===15&&limits.cpu_seconds===120,"absolute wall/work/retention/CPU bounds");
  check(limits.address_space_bytes===536870912&&limits.file_bytes===8388608&&limits.max_cases===8192&&limits.max_root_bytes===402653184&&limits.max_wire_bytes===419430400,"memory/file/case/stream limits");
  check(limits.export_total_raw_bytes===4194304&&limits.chunk_bytes===12288&&limits.json_report_bytes===2097152,"finite whole report export budgets");
  const relations=[
    ["first push attempt and fixed repository/ref",['os.environ.get("GITHUB_RUN_ATTEMPT") == "1"','os.environ.get("GITHUB_EVENT_NAME") == "push"','os.environ.get("GITHUB_REPOSITORY") == REPO']],
    ["workflow-pinned complete request",['"workflow-pinned whole request and0644 mode"','set(request["inputs"]) == set(ROLES)']],
    ["whole fixed source identities and original plan join",['"whole fixed input: " + role','"plan source joins independently pinned input"']],
    ["actual Python whole binary recorded",['read_file(python, LIMITS["python_tool_max_bytes"])','interpreter libraries and runner SDK not sealed']],
    ["selected private controller source modules only",['role in ("binder_source", "emitter_source", "summary_source")','compile(inputs[role], module.__file__, "exec", dont_inherit=True, optimize=0)']],
    ["once-only bound model emitter and summary",['with owner as binding:','retained["emitter_report"] = emitter.emit_expected_cases(models, stream)','retained["stream_summary"] = stream.finish(retained["emitter_report"])']],
    ["historical emitter field retained",['emitter_report.get("model_binding_status") == "MODELS_NOT_BOUND"','report["emitter_historical_binding_field_preserved"] = True']],
    ["model summary full six-root accounting",['2 * (160 + 4096 + 13712) * summary["cases"]','"independent whole stream agrees: " + key']],
    ["binder full input and lifecycle join",['len(receipt["inputs"]) == 24','("CLOSED" if closed else "ACTIVE")','"first_failure" not in receipt']],
    ["caller readback and final cleanup required",['retained["binding_readback"] = binding.verify_inputs()','validate_binding_receipt(owner.receipt, repo, rows, closed=True)','cleanup["owned_modules"] == 22']],
    ["all three exact readback phases",['["post_binding", "caller", "pre_cleanup"] if closed else ["post_binding"]','"complete ordered binder readback event"']],
    ["first error retained before owner exit",['remember_failure(report, retained, exc, stage)','if report["first_failure"] is None:']],
    ["owned controller modules removed",['sys.modules.get(name) is module','report["controller_module_cleanup"] = cleanup_modules(owned)']],
    ["original terminal and marker needed for handoff",['"requires_successful_original_job_terminal": True','"ci_report_valid_for_handoff": False']],
    ["uncatchable absolute deadline stays armed",['signal.signal(signal.SIGALRM, signal.SIG_DFL)','hard_deadline - time.monotonic()','remaining = min(LIMITS["retention_seconds"], hard_deadline - time.monotonic())','os._exit(124)']],
    ["data-only audit guard",['"subprocess.Popen"','"ctypes.dlopen"','"socket.connect"','sys.addaudithook(guard)']],
    ["whole source and output custody after model use",['report["inputs_after"] = reread(repo, rows, inputs)','report["output_inventory"] = inventory(scene)']],
    ["complete required outputs before success",['set(report["output_inventory"]["files"]) == set(EXPORTS) - {"ci-report.json"}','"every required complete model receipt and stream retained"']],
    ["all export files prechecked before frames",['# Admit every entire selected file before producing any file frame.','"all selected raw exports at most4MiB"']],
    ["saved bytes and all inputs rechecked after export",['"saved output unchanged during export"','"complete saved scene unchanged during export"']],
    ["export mode cannot invoke models",['"mode": "READ_EXISTING_SAVED_OUTPUTS_ONLY"','return export_saved(repo, scene) if args.export_only else execute(repo, scene)']],
    ["native/runtime acceptance remains false",['"runtime_qualified": False, "native_qualified": False','"full_linux_acceptance": "HOLD"','"automatic_retry": False']]
  ];
  for(const [label,parts]of relations)check(parts.every(p=>source.includes(p)),label);
  check((source.match(/emitter\.emit_expected_cases\(/g)||[]).length===1&&(source.match(/stream\.finish\(/g)||[]).length===1&&(source.match(/binder\.bind_models\(/g)||[]).length===1,"sole binder/emitter/finish invocation sites");
  const exporting=source.slice(source.indexOf("def export_saved("),source.indexOf("def main("));
  check(!/emit_expected_cases\(|bind_models\(|\.finish\(|load_verified_module\(/.test(exporting),"exporter has no binding/emitter/source execution call");
  check(!/setitimer\(signal\.ITIMER_REAL,\s*0\s*\)/.test(source),"no wall timer disarm");
  check(source.indexOf('total <= LIMITS["export_total_raw_bytes"]')<source.indexOf('emit("SESSION",'),"whole export budget before first session frame");
  return{schema:"heptakernel.ordinary32-model-controller-independent-source-relations.v1",status:"SOURCE_RELATIONS_PASS",source:actual,checks,check_count:checks.length,roles,limits,actual_actions:{python_calls:0,model_calls:0,native_calls:0,guest_boots:0,workflow_activations:0}};
}
