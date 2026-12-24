import contextlib, hashlib, importlib.util, json, os, runpy, stat, sys, tempfile, time, traceback, unittest
from pathlib import Path
BASE = Path("/home/qian-qi/.heptakernel-active-6caa/linux-source-family-inventory-659-r2")
ROOT = BASE / "HeptaKernel"
OUT = BASE / "source-controls-r1"
INPUT = BASE / "review/inputs.json"
raw = INPUT.read_bytes()
if hashlib.sha256(raw).hexdigest() != "8c4a5e32d1e3c7f4b3cc973e8ae080fdb37572c9e0f693d543267f5571fae187":
    raise ValueError("prepared input manifest changed")
m = json.loads(raw)
if Path(m["root"]) != ROOT or ROOT.resolve(strict=True) != ROOT:
    raise ValueError("exact prepared root")
OUT.mkdir(mode=0o700,parents=False,exist_ok=False)
TEMP = OUT / "temporary"
TEMP.mkdir(mode=0o700)
tempfile.tempdir = str(TEMP)
def snapshot():
    actual = {}
    paths = sorted(p.relative_to(ROOT).as_posix() for p in ROOT.rglob("*") if p.is_file() or p.is_symlink())
    if paths != sorted(m["files"]):
        raise ValueError("complete13-input physical listing changed")
    for relative,pin in m["files"].items():
        p = ROOT / relative
        a = p.lstat()
        if not stat.S_ISREG(a.st_mode) or a.st_nlink != 1 or p.resolve(strict=True) != p:
            raise ValueError("regular canonical input required")
        data = p.read_bytes()
        z = p.lstat()
        if any(getattr(a,k) != getattr(z,k) for k in ("st_dev","st_ino","st_mode","st_size","st_mtime_ns","st_ctime_ns")):
            raise ValueError("source changed during read")
        item = {"bytes":len(data),"sha256":hashlib.sha256(data).hexdigest(),"git_blob_sha":hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest(),"mode":stat.S_IMODE(z.st_mode)}
        if item != pin:
            raise ValueError("full source identity changed: "+relative)
        actual[relative] = item
    return actual
git_commands = []
forbidden = []
def audit(event,args):
    if event == "subprocess.Popen":
        executable, argv = args[0], args[1]
        allowed = False
        if executable in ("git","/usr/bin/git") and isinstance(argv,(list,tuple)) and argv and argv[0] in ("git","/usr/bin/git"):
            if len(argv)==4 and list(argv[1:3])==["init","-q"]:
                allowed = Path(argv[3]).resolve().is_relative_to(TEMP)
            elif len(argv)>=5 and argv[1]=="-C":
                path = Path(argv[2]).resolve()
                tail = list(argv[3:])
                allowed = (path==ROOT or path.is_relative_to(TEMP)) and tail in (["rev-parse","--show-toplevel"],["ls-files","--cached","--others","--exclude-standard","-z"])
                allowed = allowed or (path.is_relative_to(TEMP) and tail==["add","."])
        if not allowed:
            forbidden.append({"event":event,"args":repr(args)})
            raise RuntimeError("only exact local Git fixture commands admitted")
        git_commands.append({"argv":list(argv),"cwd":args[2]})
    elif event.startswith(("socket.","ctypes.")) or event in {"os.system","os.exec","os.spawn","os.posix_spawn","os.posix_spawnp","pty.spawn"}:
        forbidden.append({"event":event,"args":repr(args)})
        raise RuntimeError("external execution outside inventory controls")
sys.addaudithook(audit)
report = {"schema":"heptakernel.source-family-inventory-actual-controls.v1","status":"FAIL","source_context":m["source_context"],"root":str(ROOT),"input_manifest_sha256":"8c4a5e32d1e3c7f4b3cc973e8ae080fdb37572c9e0f693d543267f5571fae187","source_input_count":13,"started_unix_ns":time.time_ns(),"project_native_calls":0,"kernel_execution":0,"full_rewrite_complete":False}
before = {}
after = {}
try:
    before = snapshot()
    with (OUT / "stdout.txt").open("x",encoding="utf-8",newline="") as stdout, (OUT / "stderr.txt").open("x",encoding="utf-8",newline="") as stderr:
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            spec = importlib.util.spec_from_file_location("inventory_actual_controls",ROOT / "tests/test_linux_source_family_inventory.py")
            module = importlib.util.module_from_spec(spec)
            sys.modules[spec.name] = module
            spec.loader.exec_module(module)
            suite = unittest.defaultTestLoader.loadTestsFromModule(module)
            if suite.countTestCases()!=16:
                raise ValueError("exact16 inventory controls required")
            result = unittest.TextTestRunner(stream=stderr,verbosity=2).run(suite)
            report.update(tests=result.testsRun,failures=[{"test":str(t),"traceback":e} for t,e in result.failures],errors=[{"test":str(t),"traceback":e} for t,e in result.errors])
            if not result.wasSuccessful() or result.testsRun!=16:
                raise ValueError("inventory controls failed")
            report["actual_inventory_counts"] = module.Controls.inventory["counts"]
            report["actual_inventory_scope"] = {key:module.Controls.inventory[key] for key in ("semantic_kconfig_closure","all_architecture_abi_complete","all_blob_contents_read","inventory_complete","full_rewrite_complete")}
            closure = runpy.run_path(str(ROOT / "tests/test_closure.py"),run_name="inventory_closure_controls")
            closure["main"]()
    closure_lines = (OUT / "stdout.txt").read_text().splitlines()
    summaries = [json.loads(line) for line in closure_lines if line.startswith("{")]
    if len(summaries)!=1 or summaries[0]["status"]!="PASS" or summaries[0]["malformed_manifests_rejected"]!=16 or summaries[0]["whole_kernel_qualified"] is not False:
        raise ValueError("complete closure mutation result missing")
    report["closure_negative_controls"] = summaries[0]
    after = snapshot()
    if after!=before or forbidden:
        raise ValueError("source snapshot or execution boundary changed")
    report["status"] = "PASS"
except BaseException as error:
    report["fatal"] = {"type":type(error).__name__,"message":str(error)}
    traceback.print_exc()
    try:
        after = snapshot()
    except BaseException as second:
        report["after_error"] = repr(second)
finally:
    report.update(source_inputs_before=before,source_inputs_after=after,source_inputs_unchanged=before==after==m["files"],forbidden_attempts=forbidden,local_git_commands=len(git_commands),finished_unix_ns=time.time_ns(),functional_read_closure_claimed=False)
    with (OUT / "git-commands.jsonl").open("x",encoding="utf-8",newline="") as stream:
        for row in git_commands:
            stream.write(json.dumps(row,sort_keys=True)+"\n")
    for name in ("stdout.txt","stderr.txt","git-commands.jsonl"):
        p = OUT / name
        if p.exists():
            data = p.read_bytes()
            report[name] = {"bytes":len(data),"sha256":hashlib.sha256(data).hexdigest()}
    with (OUT / "report.json").open("x",encoding="utf-8",newline="") as stream:
        stream.write(json.dumps(report,sort_keys=True,indent=2)+"\n")
    print(json.dumps({"status":report["status"],"tests":report.get("tests",0),"failures":len(report.get("failures",[])),"errors":len(report.get("errors",[])),"source_inputs":13,"report":str(OUT / "report.json")},sort_keys=True))
raise SystemExit(0 if report["status"]=="PASS" else 1)
