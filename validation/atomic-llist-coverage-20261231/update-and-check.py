import copy, hashlib, importlib.util, json, pathlib, collections
root = pathlib.Path(__file__).resolve().parent
before_raw = (root / "coverage-before.json").read_bytes()
git_sha = hashlib.sha1(b"blob " + str(len(before_raw)).encode() + b"\0" + before_raw).hexdigest()
if git_sha != "05e1e528e867998cb3c3329c17f26bd3f3ca2fb7":
    raise ValueError("coverage input differs from pinned main")
before = json.loads(before_raw)
dump = lambda x: (json.dumps(x, indent=2, sort_keys=True, allow_nan=False) + "\n").encode()
delta = json.loads((root / "delta.json").read_bytes())
after = copy.deepcopy(before)
after["snapshot"] = "atomic-llist-component-progress-20261231"
gate = next(x for x in after["gates"] if x["id"] == "concurrency-ordering")
def extend(row, paths, evidence):
    for path in paths:
        if path not in row["implementation_paths"]: row["implementation_paths"].append(path)
    for value in evidence:
        if value not in row["evidence"]: row["evidence"].append(value)
extend(gate, ["src/linux_llist_v1.hepta", "src/linux_atomic64_core_v1.hepta"],
       delta["llist_evidence"] + delta["atomic64_evidence"])
gate["verified_subset"] += delta["gate_addendum"]
affected = {("lib", "lib"): (["src/linux_llist_v1.hepta"], delta["llist_evidence"]),
            ("include", "include/linux"): (["src/linux_llist_v1.hepta"], delta["llist_evidence"]),
            ("arch", "arch/x86"): (["src/linux_atomic64_core_v1.hepta"], delta["atomic64_evidence"])}
for (group, path), (sources, evidence) in affected.items():
    row = next(x for x in after["source_family_obligations"][group] if x["path"] == path)
    if row["status"] != "IN_PROGRESS": raise ValueError("unexpected original family status")
    extend(row, sources, evidence)
for checkpoint in delta["checkpoints"]:
    if any(x.get("commit") == checkpoint["commit"] for x in after["progress_checkpoints"]):
        raise ValueError("duplicate progress checkpoint")
    after["progress_checkpoints"].append(checkpoint)
for key in before:
    if key not in {"snapshot", "gates", "source_family_obligations", "progress_checkpoints"}:
        if after[key] != before[key]: raise ValueError("unrelated top-level change")
for old, new in zip(before["gates"], after["gates"]):
    if old["id"] != "concurrency-ordering":
        if new != old: raise ValueError("unrelated gate change")
    elif any(new[k] != v for k, v in old.items() if k not in {"implementation_paths", "evidence", "verified_subset"}):
        raise ValueError("gate status or acceptance changed")
for group, rows in before["source_family_obligations"].items():
    for old, new in zip(rows, after["source_family_obligations"][group]):
        if (group, old["path"]) not in affected:
            if old != new: raise ValueError("unrelated family changed")
        elif any(new[k] != v for k, v in old.items() if k not in {"implementation_paths", "evidence"}):
            raise ValueError("family status or identity changed")
if after["progress_checkpoints"][:len(before["progress_checkpoints"])] != before["progress_checkpoints"]:
    raise ValueError("historical checkpoints changed")
spec = importlib.util.spec_from_file_location("retained_closure_identity", root / "check_closure.py")
module = importlib.util.module_from_spec(spec)
exec(compile((root / "check_closure.py").read_bytes(), str(root / "check_closure.py"), "exec"), module.__dict__)
module.check_source_family_identities(after["source_family_obligations"])
keys = ("number", "abi", "name", "entry", "extra", "baseline_behavior")
identities = sorted([{k:r[k] for k in keys} for r in after["x86_64_syscall_table"]], key=lambda r:(r["number"],r["abi"]))
if module.canonical_sha(identities) != module.SYSCALL_IDENTITIES:
    raise ValueError("syscall baseline identity")
if after["full_rewrite_complete"] or after["inventory_complete"]:
    raise ValueError("unexpected complete claim")
text = before_raw.decode("utf-8")
decoder = json.JSONDecoder()
def skip(position):
    while text[position].isspace(): position += 1
    return position
def object_spans(start):
    if text[start] != "{": raise ValueError("expected object")
    position, result = skip(start + 1), {}
    while text[position] != "}":
        key, position = decoder.raw_decode(text, position)
        position = skip(position)
        if text[position] != ":": raise ValueError("expected colon")
        begin = skip(position + 1)
        _, end = decoder.raw_decode(text, begin)
        result[key] = (begin, end)
        position = skip(end)
        if text[position] == ",": position = skip(position + 1)
        elif text[position] != "}": raise ValueError("expected object separator")
    return result
def array_spans(start):
    if text[start] != "[": raise ValueError("expected array")
    position, result = skip(start + 1), []
    while text[position] != "]":
        begin = position
        _, end = decoder.raw_decode(text, begin)
        result.append((begin, end))
        position = skip(end)
        if text[position] == ",": position = skip(position + 1)
        elif text[position] != "]": raise ValueError("expected array separator")
    return result
def formatted(value, width):
    return json.dumps(value, indent=2, sort_keys=True, allow_nan=False).replace("\n", "\n" + " " * width)
top = object_spans(skip(0))
edits = [(top["snapshot"][0], top["snapshot"][1], json.dumps(after["snapshot"]))]
for begin, end in array_spans(top["gates"][0]):
    row = json.loads(text[begin:end])
    if row["id"] == "concurrency-ordering": edits.append((begin, end, formatted(gate, 4)))
families = object_spans(top["source_family_obligations"][0])
for group, path in affected:
    for begin, end in array_spans(families[group][0]):
        row = json.loads(text[begin:end])
        if row["path"] == path:
            updated = next(x for x in after["source_family_obligations"][group] if x["path"] == path)
            edits.append((begin, end, formatted(updated, 6)))
checkpoints = array_spans(top["progress_checkpoints"][0])
position = checkpoints[-1][1]
edits.append((position, position, ",\n    " + ",\n    ".join(formatted(x, 4) for x in delta["checkpoints"])))
if len(edits) != 6: raise ValueError("unexpected number of scoped replacements")
result = text
for begin, end, value in sorted(edits, reverse=True): result = result[:begin] + value + result[end:]
raw = result.encode("utf-8")
if json.loads(raw) != after: raise ValueError("scoped serialization differs from checked object")
(root / "coverage-after.json").write_bytes(raw)
def counts(rows): return dict(sorted(collections.Counter(x["status"] for x in rows).items()))
report = {"schema":"heptakernel.atomic-llist-ledger-check.v1", "status":"PASS", "base_commit":"5e723ed3724e740ce71018f33b804de57f292add",
          "before_git_blob":git_sha, "after_sha256":hashlib.sha256(raw).hexdigest(),
          "after_git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest(),
          "gate_statuses":counts(after["gates"]), "syscall_statuses":counts(after["x86_64_syscall_table"]),
          "source_family_statuses":counts([row for rows in after["source_family_obligations"].values() for row in rows]),
          "historical_checkpoints_preserved":len(before["progress_checkpoints"]),
          "new_checkpoints":len(delta["checkpoints"]), "fixed_family_and_syscall_identities":"PASS",
          "all_statuses_and_acceptance_conditions_unchanged":True,
          "full_rewrite_complete":False, "inventory_complete":False,
          "new_compiler_invocations":0, "new_native_subject_calls":0, "new_guest_executions":0,
          "scope":"Structural ledger update; no full candidate or native requalification"}
(root / "report.json").write_bytes(dump(report))
print(dump(report).decode(), end="")
