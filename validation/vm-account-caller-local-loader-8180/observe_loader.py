#!/usr/bin/env python3
"""One metadata-only loader resolution for the actual local objdump profile."""
import hashlib, json, os, pathlib, re, resource, signal, stat, subprocess, time
BASE = pathlib.Path("/tmp/heptakernel-8180-caller-loader-local-01")
PROFILE = BASE / "profile.json"
ENV = {"PATH": "", "LC_ALL": "C"}
PROFILE_GIT = "865513908306e84e1c70d57ceeabb647cb2297c0"
def ident(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}
def save(name, obj):
    raw = (json.dumps(obj, indent=2, sort_keys=True) + "\n").encode()
    with (BASE / name).open("xb") as f: f.write(raw)
    os.chmod(BASE / name, 0o600)
    return ident(raw)
raw = PROFILE.read_bytes()
assert ident(raw)["git_blob"] == PROFILE_GIT
profile = json.loads(raw)
nodes = profile["nodes"]
by_name = {v["ELF"]["SONAME"]: k for k,v in nodes.items() if v["ELF"]["SONAME"]}
reachable = set()
def walk(key):
    if key in reachable: return
    reachable.add(key)
    row = nodes[key]
    assert not row["ELF"]["RPATH"] and not row["ELF"]["RUNPATH"]
    for name in row["ELF"]["needed"]: walk(by_name[name])
    if row.get("actual_interpreter_path"):
        matches = [k for k,v in nodes.items() if v["canonical_path"] == row["actual_interpreter_path"]["canonical_path"]]
        assert len(matches) == 1
        walk(matches[0])
walk("/usr/bin/x86_64-linux-gnu-objdump")
expected = {nodes[k]["ELF"]["SONAME"]: nodes[k] for k in reachable if nodes[k]["ELF"]["SONAME"]}
assert len(expected) == 8 and "libjansson.so.4" not in expected
def inventory():
    result = {}
    all_rows = dict(nodes)
    all_rows.update(profile["configuration_files"])
    for supplied,row in all_rows.items():
        p = pathlib.Path(supplied)
        if row.get("present") is False:
            assert not p.exists() and not p.is_symlink(), supplied
            result[supplied] = {"present": False}
            continue
        canonical = p.resolve(strict=True)
        assert str(canonical) == row["canonical_path"]
        assert canonical.is_file() and not canonical.is_symlink()
        data = canonical.read_bytes()
        actual = ident(data)
        assert all(actual[k] == row[k] for k in actual), supplied
        mode = stat.S_IMODE(canonical.stat().st_mode)
        assert mode == row["mode"], supplied
        result[supplied] = {"canonical_path": str(canonical), **actual, "mode": mode}
    assert set(str(p) for p in pathlib.Path("/etc/ld.so.conf.d").glob("*") if p.is_file()) == {
        p for p in profile["configuration_files"] if p.startswith("/etc/ld.so.conf.d/")
    }
    assert ident(PROFILE.read_bytes())["git_blob"] == PROFILE_GIT
    return result
def child_limits():
    resource.setrlimit(resource.RLIMIT_AS, (2*1024**3, 2*1024**3))
    resource.setrlimit(resource.RLIMIT_FSIZE, (1024**2, 64*1024**2))
    resource.setrlimit(resource.RLIMIT_CPU, (60, 60))
before = inventory()
source_id = ident(pathlib.Path(__file__).read_bytes())
argv = ["/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2", "--list", "/usr/bin/x86_64-linux-gnu-objdump"]
start = {"argv": argv, "environment": ENV, "timeout_seconds": 60, "before": before,
         "source": source_id, "profile": ident(raw), "actual_command_starts": 0}
save("start.json", start)
proc = None
started = time.monotonic()
timed_out = False
error = None
resolved = {}
vdso = 0
try:
    with (BASE/"stdout").open("xb") as out, (BASE/"stderr").open("xb") as err:
        os.chmod(BASE/"stdout",0o600); os.chmod(BASE/"stderr",0o600)
        proc = subprocess.Popen(argv, cwd=BASE, env=ENV, stdin=subprocess.DEVNULL,
                                stdout=out, stderr=err, close_fds=True,
                                start_new_session=True, preexec_fn=child_limits)
        try: proc.wait(timeout=60)
        except subprocess.TimeoutExpired:
            timed_out = True
            try: os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError: pass
            proc.wait(timeout=10)
    try: os.killpg(proc.pid, 0)
    except ProcessLookupError: group_absent = True
    else:
        group_absent = False
        os.killpg(proc.pid, signal.SIGKILL)
        raise RuntimeError("unexpected surviving metadata command process group")
    stdout=(BASE/"stdout").read_bytes(); stderr=(BASE/"stderr").read_bytes()
    assert not timed_out and proc.returncode == 0 and not stderr and len(stdout) <= 1024**2
    for line in stdout.decode("ascii").splitlines():
        if re.fullmatch(r"\s*linux-vdso\.so\.1 \(0x[0-9a-f]+\)", line):
            vdso += 1; continue
        m=re.fullmatch(r"\s*([^\s]+) => (/[^\s]+) \(0x[0-9a-f]+\)",line)
        if m: name,path=m.groups()
        else:
            m=re.fullmatch(r"\s*(/[^\s]+) \(0x[0-9a-f]+\)",line)
            assert m, repr(line)
            path=m.group(1); name=pathlib.Path(path).name
        assert name in expected and name not in resolved, name
        p=pathlib.Path(path).resolve(strict=True)
        assert str(p)==expected[name]["canonical_path"], name
        actual=ident(p.read_bytes())
        assert all(actual[k]==expected[name][k] for k in actual), name
        resolved[name]={"printed_path":path,"canonical_path":str(p),**actual}
    assert set(resolved)==set(expected) and vdso==1
except BaseException as exc:
    error={"type":type(exc).__name__,"message":str(exc)}
    if proc is not None and proc.poll() is None:
        try: os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError: pass
        proc.wait(timeout=10)
try:
    after=inventory()
    assert after==before and ident(pathlib.Path(__file__).read_bytes())==source_id
except BaseException as exc:
    after=None
    if error is None: error={"type":type(exc).__name__,"message":str(exc)}
report={"schema":"heptakernel.root-caller-local-loader-resolution.v1",
        "status":"LOCAL_ACTUAL_LOADER_RESOLUTION_PASS" if error is None else "FAIL",
        "profile":ident(raw),"source":source_id,"argv":argv,"environment":ENV,
        "actual_command_starts":int(proc is not None),"exit_code":None if proc is None else proc.returncode,
        "timed_out":timed_out,"timeout_seconds":60,"seconds":time.monotonic()-started,
        "process_group_absent":False if proc is None else bool(locals().get("group_absent",False)),
        "streams_closed_before_readback":True,"resolved":resolved,"vdso_lines":vdso,
        "stdout":ident((BASE/"stdout").read_bytes()) if (BASE/"stdout").exists() else None,
        "stderr":ident((BASE/"stderr").read_bytes()) if (BASE/"stderr").exists() else None,
        "all_profile_nodes_and_configuration_before":before,"all_profile_nodes_and_configuration_after":after,
        "historical_libzstd_difference":profile["historical_difference_preserved"],
        "additional_captured_unloaded_library":"libjansson.so.4",
        "original_suffix_objdump_invocations":0,"Analyzer_calls":0,"native_or_guest_entries":0,
        "error":error}
save("report.json",report)
print(json.dumps({"status":report["status"],"actual_command_starts":report["actual_command_starts"],
                 "resolved_libraries":len(resolved),"exit_code":report["exit_code"],"report":ident((BASE/"report.json").read_bytes()),"error":error}))
raise SystemExit(0 if error is None else 1)
