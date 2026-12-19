function reviewCollectorSources(input, H) {
  const records = [];
  function check(name, condition, details) {
    records.push({name, passed: Boolean(condition), details});
    if (!condition) throw new Error("SOURCE_DATA_CONTROL_FAILED:" + name);
  }
  const identity = s => H.identityData(H.utf8Data(s));
  const canonical = x => JSON.stringify(x && typeof x === "object" && !Array.isArray(x) ?
    Object.fromEntries(Object.keys(x).sort().map(k => [k, JSON.parse(canonical(x[k]))])) :
    Array.isArray(x) ? x.map(y => JSON.parse(canonical(y))) : x);
  const same = (a, b) => canonical(a) === canonical(b);
  function exactReplace(source, before, after) {
    if (source.split(before).length !== 2) throw new Error("NONUNIQUE_EXACT_EDIT");
    return source.replace(before, after);
  }
  function blocks(source) {
    const heads = [...source.matchAll(/^(?:class|def) ([A-Za-z_]\w*)[^\n]*/gm)];
    const footer = source.lastIndexOf('\nif __name__');
    return Object.fromEntries(heads.map((m, i) => [m[1],
      source.slice(m.index, i + 1 < heads.length ? heads[i + 1].index :
        footer >= m.index ? footer : source.length)]));
  }
  const whole = Object.fromEntries(Object.keys(input.sources).map(role => [role, identity(input.sources[role])]));
  check("complete_input_identities", Object.keys(input.identities).every(k =>
    same(whole[k], input.identities[k])), whole);

  const preflight = {
    before: "    def __init__(self):\n        self.started = time.monotonic()\n",
    after: "    def __init__(self):\n" +
      '        need(sys.implementation.name == "cpython" and sys.platform == "linux" and\n' +
      '             sys.flags.isolated == 1 and sys.flags.ignore_environment == 1 and\n' +
      '             sys.flags.no_site == 1 and sys.flags.dont_write_bytecode == 1 and\n' +
      '             sys.flags.optimize == 0 and __debug__, "ISOLATED_CPYTHON_LINUX_I_S_B_REQUIRED")\n' +
      '        need(threading.current_thread() is threading.main_thread() and\n' +
      '             threading.active_count() == 1, "SINGLE_MAIN_THREAD_BEFORE_OWN_WATCHDOG")\n' +
      "        self.started = time.monotonic()\n"
  };
  check("initial_preflight_revision_forward_and_inverse",
    exactReplace(input.sources.initial, preflight.before, preflight.after) === input.sources.preflight &&
    exactReplace(input.sources.preflight, preflight.after, preflight.before) === input.sources.initial,
    {delta_bytes: whole.preflight.bytes - whole.initial.bytes, edits: 1});

  const edits = [
    {before: "        self.started = time.monotonic()\n",
     after: "        inherited_mask = signal.pthread_sigmask(signal.SIG_BLOCK, set())\n" +
       "        need(not ({signal.SIGALRM, signal.SIGUSR1} & inherited_mask),\n" +
       '             "DEADLINE_SIGNALS_MUST_BE_UNBLOCKED")\n' +
       "        self.started = time.monotonic()\n"},
    {before: '        signal.setitimer(signal.ITIMER_REAL, LIMITS["wall_seconds"])\n',
     after: "        remaining = self.hard_deadline - time.monotonic()\n" +
       '        need(remaining > 0, "HARD_DEADLINE_BEFORE_ARM")\n' +
       "        signal.setitimer(signal.ITIMER_REAL, remaining)\n"}
  ];
  let forward = input.sources.preflight, reverse = input.sources.final;
  for (const edit of edits) forward = exactReplace(forward, edit.before, edit.after);
  for (const edit of [...edits].reverse()) reverse = exactReplace(reverse, edit.after, edit.before);
  check("deadline_revision_forward_and_inverse",
    forward === input.sources.final && reverse === input.sources.preflight,
    {delta_bytes: whole.final.bytes - whole.preflight.bytes, edits: 2, complete_source_equality: true});

  const initialBlocks = blocks(input.sources.initial), finalBlocks = blocks(input.sources.final);
  const preserved = Object.keys(initialBlocks).filter(name => name !== "Clock");
  check("all_non_clock_top_level_blocks_preserved",
    Object.keys(initialBlocks).length === Object.keys(finalBlocks).length &&
    preserved.length === 36 && preserved.every(name => initialBlocks[name] === finalBlocks[name]),
    {unchanged_blocks: preserved.map(name => ({name, identity: identity(finalBlocks[name])})),
      changed_blocks: ["Clock"]});

  const consumerBlocks = blocks(input.sources.consumer);
  let transfer = consumerBlocks.verify_saved_log;
  transfer = exactReplace(transfer, "def verify_saved_log(log_raw, expected):",
    "def verify_saved_log(log_raw, expected, clock):");
  transfer = exactReplace(transfer, '    text = log_raw.decode("utf-8", "strict")',
    '    clock.work()\n    text = log_raw.decode("utf-8", "strict")');
  transfer = exactReplace(transfer, "    for raw_line in text.splitlines():\n",
    "    for raw_line in text.splitlines():\n        clock.work()\n");
  check("complete_three_file_log_verifier_source_relation",
    transfer + "\n" === finalBlocks.verify_saved_log,
    {exact_semantic_edits: ["clock parameter", "entry work checkpoint", "per-line work checkpoint"],
      additional_trailing_newlines: 1,
      consumer_identity: identity(consumerBlocks.verify_saved_log),
      collector_identity: identity(finalBlocks.verify_saved_log),
      original_log_or_Python_verifier_executed: false});

  const contract = JSON.parse(input.sources.contract);
  const campaign = JSON.parse(input.sources.campaign);
  const consumerPin = name => {
    const line = input.sources.consumer.match(new RegExp("^" + name + " = (\\{[^\\n]+\\})$", "m"));
    if (!line) throw new Error("CONSUMER_PIN_MISSING:" + name);
    return JSON.parse(line[1]);
  };
  check("frozen_consumer_contract_and_campaign_relation",
    same(contract.source_pins.request, whole.campaign) &&
    same(contract.source_pins.request, consumerPin("REQUEST_ID")) &&
    same(contract.source_pins.runner, consumerPin("RUNNER_ID")) &&
    same(contract.source_pins.baseline_preparer, consumerPin("BASELINE_ID")) &&
    same(whole.contract, consumerPin("CONTRACT_ID")) &&
    same(campaign.prior_zero_subject_failure.original, contract.prior_original) &&
    same(contract.top_level_exact_fields,
      ["schema", "github", "source_pins", "prior_original", "server_files", "scene_files",
       "artifact", "original_server_provenance"]),
    {required_run: contract.required_github_for_future_receipt.run_id,
      required_job: contract.required_github_for_future_receipt.job_id,
      required_head: contract.required_github_for_future_receipt.head,
      receipt_fields: contract.top_level_exact_fields.length,
      receipt_is_an_original_observation: false});

  const apiJsonRoles = [...finalBlocks.acquire.matchAll(/client\.json\("([^"]+)"/g)].map(m => m[1]);
  const redirectRoles = [...finalBlocks.acquire.matchAll(/client\.download\("([^"]+)"/g)].map(m => m[1]);
  check("fixed_read_only_acquisition_call_graph",
    same(apiJsonRoles, ["original-run", "original-jobs", "original-artifacts"]) &&
    same(redirectRoles, ["original-job-log", "original-artifact"]) &&
    (input.sources.final.match(/method="GET"/g) || []).length === 1 &&
    (input.sources.final.match(/signal\.setitimer\(/g) || []).length === 1 &&
    !/\b(?:eval|exec|compile)\s*\(/.test(input.sources.final) &&
    !/^import (?:subprocess|ctypes|mmap|importlib|runpy)\b/m.test(input.sources.final),
    {source_call_graph_GETs: apiJsonRoles.length + 2 * redirectRoles.length,
      API_body_requests: apiJsonRoles.length, manually_checked_redirect_downloads: redirectRoles.length,
      actual_HTTP_requests_by_reviewer: 0, imported_repository_modules: 0});

  const ALRM = "SIGALRM", USR1 = "SIGUSR1";
  const maskCases = [
    {mask: [], expected: true},
    {mask: ["SIGCHLD"], expected: true},
    {mask: [ALRM], expected: false},
    {mask: [USR1], expected: false},
    {mask: [ALRM, USR1], expected: false}
  ];
  for (let i = 0; i < maskCases.length; i++) {
    const row = maskCases[i], admitted = !row.mask.some(s => s === ALRM || s === USR1);
    check("independent_signal_mask_set_model_" + i, admitted === row.expected,
      {blocked_signal_names: row.mask, expected_admission: row.expected,
        actual_signal_or_thread_operation: false});
  }
  const start = 100, hard = start + 180;
  const times = [100, 100.125, 279, 280, 281];
  for (let i = 0; i < times.length; i++) {
    const now = times[i], remaining = hard - now, admitted = remaining > 0;
    check("independent_absolute_deadline_arithmetic_" + i,
      admitted ? now + remaining === hard && remaining <= 180 : remaining <= 0,
      {start, now, hard_deadline: hard, remaining, expected_arm: admitted,
        actual_timer_or_sleep: false});
  }
  return {schema: "heptakernel.ordinary32-acquisition-source-peer-controls.v1",
    status: "V8_SOURCE_RELATIONS_AND_INDEPENDENT_SCALAR_MODELS_PASS",
    checks: records.length, records,
    execution: {Python: 0, AST: 0, collector: 0, HTTP_acquisition: 0, ZIP: 0,
      original_report_or_scene: 0, compiler: 0, linker: 0, gate: 0, native: 0, guest: 0},
    source_only: true, acquisition_succeeded: false, runtime_qualified: false};
}
