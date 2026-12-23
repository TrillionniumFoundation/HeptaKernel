#!/usr/bin/env python3
"""One reviewed pure source/data control run; no project child or native execution."""
from pathlib import Path
import ast, contextlib, hashlib, importlib, io, json, os, re, runpy, stat, sys, sysconfig, traceback
BASE = Path("/home/qian-qi/.heptakernel-active-6caa/linux-clocksource-elapsed-native-candidate-r1")
ROOT, Q = BASE / "HeptaKernel", BASE / "qualified-tools"
OUT = BASE / "source-controls-r2"
PREP = BASE / "preparation-r1"
AUDIT_INPUT = BASE / "source-audit-input-r1.json"
assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and __debug__
assert OUT.is_absolute() and OUT.resolve() == OUT and not OUT.exists()
for protected in (ROOT, Q):
    assert not OUT.is_relative_to(protected) and not protected.is_relative_to(OUT)
OUT.mkdir(mode=0o700)
TEMP = OUT / "temporary"
TEMP.mkdir(mode=0o700)
assert Path(os.environ["TMPDIR"]) == TEMP
assert sys.pycache_prefix == str(OUT / "unused-bytecode")
def sha(raw):
    return hashlib.sha256(raw).hexdigest()
def ident(path):
    path = Path(path)
    assert path.resolve() == path
    before = path.lstat()
    assert stat.S_ISREG(before.st_mode) and before.st_nlink == 1
    with path.open("rb") as stream:
        raw = stream.read()
        held = os.fstat(stream.fileno())
    after = path.lstat()
    key = lambda st: (st.st_dev, st.st_ino, st.st_size, st.st_mode, st.st_mtime_ns, st.st_ctime_ns, st.st_nlink)
    assert key(before) == key(held) == key(after)
    return dict(bytes=len(raw), mode=stat.S_IMODE(after.st_mode), sha256=sha(raw),
        git_blob=hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest())
def save(path, value):
    raw = (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()
    path.write_bytes(raw)
    return ident(path)
inputs_raw = AUDIT_INPUT.read_bytes()
inputs = json.loads(inputs_raw)
declared = inputs["declared_sources"]
physical = inputs["physical_sources"]
qualification = inputs["qualifications"]
assert len(declared) == 79 and len(physical) == 128 and len(qualification) == 9
assert set(declared) <= set(physical)
for name, expected in declared.items():
    assert expected == physical[name]
before = {name: ident(ROOT/name) for name in physical}
before_q = {name: ident(Q/name) for name in qualification}
assert before == physical and before_q == qualification
stdlib_files = {path: ident(Path(path)) for path in inputs["stdlib"]}
assert stdlib_files == inputs["stdlib"]
(OUT / "audit-input.json").write_bytes(inputs_raw)
(OUT / "auditor.py").write_bytes(Path(__file__).read_bytes())
(OUT / "source-before.json").write_text(json.dumps(before, sort_keys=True, indent=2) + "\n")
(OUT / "qualifications-before.json").write_text(json.dumps(before_q, sort_keys=True, indent=2) + "\n")
snapshots = {}
for name in declared:
    destination = OUT / "source-snapshots" / name
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes((ROOT/name).read_bytes())
    destination.chmod(declared[name]["mode"])
    snapshots[name] = ident(destination)
assert snapshots == declared
inventory_paths = {str(ROOT/name): expected for name, expected in physical.items()}
inventory_paths.update({str(Q/name): expected for name, expected in qualification.items()})
outer_files = {str(Path(__file__).resolve()): ident(Path(__file__).resolve()),
               str(AUDIT_INPUT): ident(AUDIT_INPUT)}
state = dict(schema="heptakernel.clocksource-elapsed-pure-source-audit.v1", status="RUNNING",
    source_root=str(ROOT), declared_source_count=len(declared), physical_source_count=len(physical),
    qualification_file_count=len(qualification), tests_planned=23, tests_run=0,
    hia_compilers=0, decoders=0, gate_calls=0, subject_loads=0, subject_calls=0,
    protected_page_operations=0, guest_executions=0, privileged_operations=0,
    source_snapshots=snapshots, raw_path_attributions=[], project_reads={}, missing_bytecode_attempts=[],
    forbidden_events=[], mutations=[], ctypes_initialization_events=[], phase="stdlib-initialization")
read_names = set()
active_open = []
original_open = os.open
stdlib_roots = tuple(dict.fromkeys(Path(p).resolve() for p in
    (sysconfig.get_path("stdlib"), sysconfig.get_path("platstdlib"))))
def under(path, root):
    return path == root or path.is_relative_to(root)
def fd_directory(number):
    assert type(number) is int and number >= 0
    held = os.fstat(number)
    assert stat.S_ISDIR(held.st_mode), ("dir_fd must name a live directory", number)
    text = os.readlink("/proc/self/fd/" + str(number))
    assert not text.endswith(" (deleted)")
    path = Path(text)
    assert path.is_absolute() and path.resolve() == path
    actual = path.stat()
    assert (actual.st_dev, actual.st_ino) == (held.st_dev, held.st_ino)
    return path, dict(fd=number, path=str(path), device=held.st_dev, inode=held.st_ino)
def attributed(path, dir_fd=None):
    if type(path) is int:
        text = os.readlink("/proc/self/fd/" + str(path))
        assert not text.endswith(" (deleted)")
        target = Path(text)
        assert target.is_absolute()
        return target.resolve(), dict(raw_fd=path, resolved=str(target.resolve()))
    raw = os.fsdecode(path)
    p = Path(raw)
    record = dict(raw_path=raw)
    if not p.is_absolute() and dir_fd is not None:
        directory, fd = fd_directory(dir_fd)
        p = directory / p
        record["dir_fd_binding"] = fd
    elif not p.is_absolute():
        p = Path.cwd() / p
        record["cwd"] = str(Path.cwd())
    resolved = p.resolve()
    record["resolved"] = str(resolved)
    return resolved, record
def open_wrapper(path, flags, mode=0o777, *, dir_fd=None):
    target, info = attributed(path, dir_fd)
    info.update(api="os.open", supplied_flags=flags, supplied_mode=mode, supplied_dir_fd=dir_fd)
    if dir_fd is not None:
        assert under(target, OUT), ("Relative fd access outside evidence", info)
    active_open.append((path, flags, target, info))
    try:
        return original_open(path, flags, mode, dir_fd=dir_fd)
    finally:
        popped = active_open.pop()
        assert popped[0] == path and popped[1] == flags
        if dir_fd is not None:
            _, current = fd_directory(dir_fd)
            assert current == info["dir_fd_binding"]
def refuse(event, info):
    row = dict(event=event, detail=info)
    state["forbidden_events"].append(row)
    raise AssertionError(row)
def require_write(event, raw, dir_fd=None):
    path, info = attributed(raw, dir_fd)
    state["raw_path_attributions"].append(dict(event=event, **info))
    if not under(path, OUT):
        refuse(event, info)
    state["mutations"].append(dict(event=event, **info))
def audit(event, args):
    if event.startswith(("subprocess.", "socket.")) or event in {
        "os.system", "os.fork", "os.forkpty", "os.posix_spawn", "os.posix_spawnp",
        "os.exec", "os.spawn", "os.spawnv", "os.spawnve", "os.spawnvp", "os.spawnvpe"}:
        refuse(event, repr(args))
    if event.startswith("ctypes."):
        permitted = (state["phase"] == "stdlib-initialization" and event == "ctypes.dlopen"
                     and len(args) == 1 and args[0] is None and not state["ctypes_initialization_events"])
        if not permitted:
            refuse(event, repr(args))
        state["ctypes_initialization_events"].append(dict(event=event, arguments=repr(args)))
    if event == "open":
        raw, opened_mode, flags = args
        if active_open and raw == active_open[-1][0] and flags in (
                active_open[-1][1], active_open[-1][1] | getattr(os, "O_CLOEXEC", 0)):
            _, _, path, info = active_open[-1]
            info = dict(info, attribution="actual-os-open-arguments")
        else:
            path, info = attributed(raw)
            info["attribution"] = "absolute-or-current-directory-open"
        state["raw_path_attributions"].append(dict(event=event, mode=opened_mode, flags=flags, **info))
        writing = bool(flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND))
        if writing:
            if not under(path, OUT):
                refuse(event, dict(info, operation="write"))
            state["mutations"].append(dict(event=event, **info))
        elif state["phase"] == "inventory-readback" and str(path) in inventory_paths:
            state.setdefault("inventory_readback_paths", []).append(str(path))
        elif str(path) in outer_files:
            pass
        elif under(path, ROOT):
            name = str(path.relative_to(ROOT))
            if name not in declared:
                refuse(event, dict(info, operation="undeclared-project-read"))
            read_names.add(name)
            state["project_reads"][name] = state["project_reads"].get(name, 0) + 1
        elif under(path, OUT):
            if not path.exists() and path.suffix == ".pyc":
                state["missing_bytecode_attempts"].append(info)
        elif any(under(path, root) for root in stdlib_roots):
            pass
        else:
            refuse(event, dict(info, operation="outside-source-stdlib-evidence"))
    if event in {"os.remove", "os.rmdir"}:
        require_write(event, args[0], None if args[1] == -1 else args[1])
    elif event == "os.mkdir":
        require_write(event, args[0], None if args[2] == -1 else args[2])
    elif event in {"os.rename", "os.replace"}:
        require_write(event, args[0], None if args[2] == -1 else args[2])
        require_write(event, args[1], None if args[3] == -1 else args[3])
    elif event == "os.chmod":
        require_write(event, args[0], None if len(args) < 3 or args[2] == -1 else args[2])
    elif event in {"os.link", "os.symlink"}:
        refuse(event, repr(args))
    elif event == "shutil.rmtree":
        require_write(event, args[0], None if len(args) < 2 or args[1] is None else args[1])
os.open = open_wrapper
sys.addaudithook(audit)
stdout, stderr = io.StringIO(), io.StringIO()
exit_code = None
caught = None
try:
    import ctypes
    assert len(state["ctypes_initialization_events"]) == 1
    assert ident(Path(ctypes.__file__).resolve()) == inputs["ctypes_stdlib"]
    state["phase"] = "project-source-controls"
    sys.path[:0] = [str(ROOT/"tests"), str(ROOT/"tools")]
    for name in declared:
        assert ident(ROOT/name) == declared[name]
    build = importlib.import_module("linux_clocksource_elapsed_v1_build_support")
    actual_declared = {str(path.relative_to(ROOT)) for path in build.source_paths()}
    assert actual_declared == set(declared), (sorted(actual_declared-set(declared)), sorted(set(declared)-actual_declared))
    state["source_paths_actual_count"] = len(actual_declared)
    prior = sys.argv
    sys.argv = [str(ROOT/"tests/test_linux_clocksource_elapsed_v1_native.py"), "-v"]
    try:
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            try:
                runpy.run_path(sys.argv[0], run_name="__main__")
                exit_code = 0
            except SystemExit as exit_result:
                exit_code = exit_result.code
    finally:
        sys.argv = prior
    assert exit_code == 0, ("source controls exit", exit_code)
    counts = re.findall(r"Ran (\d+) tests?", stderr.getvalue())
    assert len(counts) == 1 and int(counts[0]) == 23
    state["tests_run"] = int(counts[0])
    assert stderr.getvalue().rstrip().endswith("OK")
    modules = {}
    for name, module in tuple(sys.modules.items()):
        raw = getattr(module, "__file__", None)
        if raw:
            path = Path(raw).resolve()
            if under(path, ROOT):
                rel = str(path.relative_to(ROOT))
                assert rel in declared
                modules[name] = dict(relative_path=rel, **ident(path))
    state["actual_project_modules"] = modules
    assert read_names == set(declared), sorted(set(declared)-read_names)
    assert not state["forbidden_events"]
    state["status"] = "PASS"
except BaseException as error:
    caught = error
    state.update(status="FAIL", error=repr(error), traceback=traceback.format_exc())
finally:
    os.open = original_open
    state["phase"] = "inventory-readback"
    try:
        after = {name: ident(ROOT/name) for name in physical}
        after_q = {name: ident(Q/name) for name in qualification}
        state["physical_after"], state["qualification_after"] = after, after_q
        assert before == after == physical and before_q == after_q == qualification
        state["all_physical_source_and_qualification_bytes_modes_unchanged"] = True
        state["declared_after"] = {name: ident(ROOT/name) for name in declared}
        assert state["declared_after"] == declared
        state["stdlib_after"] = {path: ident(Path(path)) for path in inputs["stdlib"]}
        assert state["stdlib_after"] == inputs["stdlib"]
        assert {path: ident(Path(path)) for path in outer_files} == outer_files
    except BaseException as error:
        state.update(status="FAIL", readback_error=repr(error), readback_traceback=traceback.format_exc())
        if caught is None:
            caught = error
    state["phase"] = "closed"
    counts = re.findall(r"Ran (\d+) tests?", stderr.getvalue())
    state["tests_run"] = int(counts[-1]) if counts else state["tests_run"]
    (OUT/"inner.stdout").write_text(stdout.getvalue())
    (OUT/"inner.stderr").write_text(stderr.getvalue())
    state["actual_project_read_count"] = len(read_names)
    state["inner_exit_code"] = exit_code
    state["whole_process_ctypes_initialization_count"] = len(state["ctypes_initialization_events"])
    state["project_phase_new_loads"] = 0
    state["project_phase_load_attempts"] = sum(row["event"] == "ctypes.dlopen" for row in state["forbidden_events"])
    state["execution_forbidden_count"] = len(state["forbidden_events"])
    state["inner_stdout"] = ident(OUT/"inner.stdout")
    state["inner_stderr"] = ident(OUT/"inner.stderr")
    save(OUT/"report.json", state)
if caught is not None:
    raise caught
print(json.dumps(dict(status=state["status"], tests=state["tests_run"],
    declared_sources=len(declared), actual_project_reads=len(read_names),
    modules=len(state.get("actual_project_modules", {})),
    stdlib_initialization_loads=len(state["ctypes_initialization_events"]),
    project_phase_loads=0, machine_execution=0), sort_keys=True))
