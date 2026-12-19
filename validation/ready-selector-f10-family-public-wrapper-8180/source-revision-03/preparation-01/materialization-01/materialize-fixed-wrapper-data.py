#!/usr/bin/env python3
"""New one-use ordinary-data materializer. No subject is imported or executed."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import resource
import signal
import stat
import sys
import termios
import traceback
import tty

ROOT = Path("/tmp/heptakernel-8180-f10-public-wrapper-materialization-l-02")
CONTROL = Path("/tmp/heptakernel-8180-f10-public-wrapper-preparation-l-02")
DEST = Path("/tmp/heptakernel-8180-f10-public-wrapper-l-02")
SOURCE = CONTROL / "source-data"
SELF = ROOT / "materialize-fixed-wrapper-data.py"
PREPARER_PIN = {"bytes":31512,"sha256":"d0e2d1f3b38bbd9779cf51650fdab33769857ea36a85c308e4f42d642c02502a","git_blob":"dbcceb59502b4957317b974c9add12dcee670f32"}
PLAN_PIN = {"bytes":40562,"sha256":"e158dc1de136740268bd508c9808d996141e5783253fed9503119bbfe44e44cd","git_blob":"c08fbac7bbf10daa36eb3f0ae58559b067f38821"}
BINARY_ROLES = {"object_dispatch_compose","object_dispatch_failstop","object_frame_content","object_idle_compensation","object_reserved_compensation","object_restore_select","object_rollback_compose","object_stack_bounded_dispatch","object_terminal_dispatch"}
SAVED_ROLES = {"source_dispatch_compose","object_dispatch_compose","source_dispatch_failstop","object_dispatch_failstop","source_frame_content","object_frame_content","source_idle_compensation","object_idle_compensation","source_reserved_compensation","object_reserved_compensation","source_restore_select","object_restore_select","source_rollback_compose","object_rollback_compose","source_stack_bounded_dispatch","object_stack_bounded_dispatch","source_terminal_dispatch","object_terminal_dispatch","raw_inventory","raw_original","raw_capture_source","raw_capture_plan","family_projection","family_original","object_table","family_inventory","compiler_template","compiler_numeric","compiler_candidate","compiler_link_input","construction_receipt","compiler_build_report","compiler_build_original","compiler_build_spec","lowering_evidence"}
SCOPE = {"materializer_invocation":1,"preparer_calls":0,"subject_AST_calls":0,"checker_calls":0,"old_method_calls":0,"archive_decodes":0,"subprocess_calls":0,"compiler_calls":0,"target_calls":0,"guest_calls":0,"ref_writes":0}
before = {}
after = {}
written = {}
host_before = {}
host_after = {}
payload_pin = None
old_tty = None

def need(ok, message):
    if not ok:
        raise ValueError(message)

def pair_object(items):
    d = {}
    for k, v in items:
        need(k not in d, "duplicate JSON key")
        d[k] = v
    return d

def strict_json(raw):
    return json.loads(raw.decode("ascii"), object_pairs_hook=pair_object,
                      parse_float=lambda x: (_ for _ in ()).throw(ValueError("fractional metadata")),
                      parse_constant=lambda x: (_ for _ in ()).throw(ValueError("nonfinite metadata")))

def identity(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
            "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode("ascii")+b"\0"+raw).hexdigest()}

def stable(s):
    return {k:str(getattr(s,"st_"+k)) for k in ("dev","ino","nlink","mode","size","mtime_ns","ctime_ns")}

def no_symlinks(path):
    p = Path(path)
    need(p.is_absolute(), "absolute path required")
    cur = Path("/")
    for part in p.parts[1:]:
        cur = cur / part
        z = os.lstat(cur)
        need(not stat.S_ISLNK(z.st_mode), "symlink component: "+str(cur))
        if cur != p:
            need(stat.S_ISDIR(z.st_mode), "non-directory ancestor")
    return os.lstat(p)

def absent(path):
    try:
        os.lstat(path)
    except FileNotFoundError:
        return True
    raise ValueError("path already exists: "+str(path))

def read_file(path, limit, private=True, expected=None):
    path = Path(path)
    s0 = no_symlinks(path)
    need(stat.S_ISREG(s0.st_mode) and s0.st_nlink == 1, "regular single-link file required")
    need(0 <= s0.st_size <= limit, "file byte bound")
    if private:
        need(stat.S_IMODE(s0.st_mode) == 0o600, "private file mode")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        f0 = os.fstat(fd)
        need(stable(s0) == stable(f0), "open changed identity")
        data = bytearray()
        while True:
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                break
            data.extend(chunk)
            need(len(data) <= limit, "read byte bound")
        f1 = os.fstat(fd)
    finally:
        os.close(fd)
    s1 = os.lstat(path)
    need(stable(s0) == stable(f1) == stable(s1), "file changed while read")
    raw = bytes(data)
    pin = identity(raw)
    need(len(raw) == s0.st_size, "read length")
    if expected is not None:
        need(pin == expected, "whole identity mismatch: "+str(path))
    return raw, {"path":str(path),"identity":pin,"stat":stable(s1)}

def host_read(row):
    original = Path(row["path"])
    resolved = original.resolve(strict=True)
    raw, receipt = read_file(resolved, 256*1024*1024, False, row["identity"])
    need(stat.S_IMODE(int(receipt["stat"]["mode"])) & 0o111 != 0, "host lacks execution metadata")
    receipt["invocation_path"] = str(original)
    receipt["resolved_path"] = str(resolved)
    receipt["launched_by_materializer"] = False
    return receipt

def write_file(path, raw):
    path = Path(path)
    no_symlinks(path.parent)
    absent(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        pos = 0
        while pos < len(raw):
            n = os.write(fd, raw[pos:])
            need(n > 0, "write made no progress")
            pos += n
        os.fsync(fd)
    finally:
        os.close(fd)
    back, receipt = read_file(path, max(len(raw),1), True, identity(raw))
    need(back == raw, "complete publication readback")
    return receipt

def write_json(path, value):
    raw = (json.dumps(value, ensure_ascii=True, indent=2, sort_keys=True)+"\n").encode("ascii")
    need(len(raw) <= 2*1024*1024, "record size bound")
    return write_file(path, raw)

def fresh():
    for p in (DEST, CONTROL/"data-01", CONTROL/"prepare.stdout", CONTROL/"prepare.stderr",
              DEST/"data-01", DEST/"admission-failure.json", DEST/"wrapper-01.stdout", DEST/"wrapper-01.stderr"):
        absent(p)
    return True

def materialize(args):
    global payload_pin, old_tty
    need(sys.platform == "linux" and sys.implementation.name == "cpython", "fixed platform")
    need(sys.flags.isolated == 1 and sys.flags.no_site == 1 and sys.dont_write_bytecode, "isolated data invocation")
    need(os.environ == {"PATH":"","LC_ALL":"C","TZ":"UTC"}, "exact clear environment")
    resource.setrlimit(resource.RLIMIT_AS, (256*1024*1024,256*1024*1024))
    resource.setrlimit(resource.RLIMIT_CPU, (30,35))
    resource.setrlimit(resource.RLIMIT_FSIZE, (8*1024*1024,8*1024*1024))
    resource.setrlimit(resource.RLIMIT_NOFILE, (64,64))
    os.umask(0o077)
    need(0 < args.payload_bytes <= 4*1024*1024, "stdin payload bound")
    need(len(args.payload_sha256) == 64 and len(args.self_sha256) == 64, "digest widths")
    own, own_receipt = read_file(SELF, 128*1024)
    need(identity(own)["sha256"] == args.self_sha256, "exact materializer source")
    need(Path(__file__).absolute() == SELF, "fixed materializer pathname")
    need(stat.S_IMODE(no_symlinks(ROOT).st_mode) == 0o700, "materialization root mode")
    absent(CONTROL)
    fresh()
    for leaf in ("materialization-report.json","failure.json","input-payload.json"):
        absent(ROOT/leaf)
    need(os.isatty(0), "dedicated input transport tty required")
    old_tty = termios.tcgetattr(0)
    tty.setraw(0, termios.TCSANOW)
    os.write(1, b"PAYLOAD_TRANSPORT_READY\n")
    os.write(3, b"PAYLOAD_TRANSPORT_READY\n")
    os.close(3)
    data = bytearray()
    while len(data) < args.payload_bytes:
        chunk = os.read(0, min(65536,args.payload_bytes-len(data)))
        need(bool(chunk), "truncated fixed payload")
        data.extend(chunk)
    termios.tcsetattr(0, termios.TCSANOW, old_tty)
    old_tty = None
    data = bytes(data)
    need(hashlib.sha256(data).hexdigest() == args.payload_sha256, "fixed payload SHA256")
    payload_pin = identity(data)
    payload = strict_json(data)
    need(set(payload) == {"schema","control","destination","files"}, "payload key set")
    need(payload["schema"] == "heptakernel.wrapper-source-materialization-payload.v1", "payload schema")
    need(payload["control"] == str(CONTROL) and payload["destination"] == str(DEST), "fixed roots")
    entries = payload["files"]
    need(isinstance(entries,list) and len(entries) == 40, "exact forty files")
    roles = [x["role"] for x in entries]
    need(len(set(roles)) == 40, "unique roles")
    content = {}
    by_role = {}
    for x in entries:
        role = x["role"]
        need(set(x) == {"role","relative_path","identity","data_base64"} if role not in SAVED_ROLES
             else set(x) == {"role","relative_path","identity","existing_saved_copy"}, "entry closed fields")
        rel = x["relative_path"]
        need(isinstance(rel,str) and rel and not rel.startswith("/") and all(y not in ("",".","..") for y in rel.split("/")), "relative path")
        need(type(x["identity"]["bytes"]) is int and x["identity"]["bytes"] <= 2*1024*1024, "fixed file bound")
        if role in SAVED_ROLES:
            raw, receipt = read_file(x["existing_saved_copy"], 2*1024*1024, True, x["identity"])
            before[role] = receipt
        else:
            raw = base64.b64decode(x["data_base64"].encode("ascii"), validate=True)
            need(identity(raw) == x["identity"], "Git transport complete identity: "+role)
            before[role] = {"identity":identity(raw),"source":"complete fixed Git blob text held as data",
                            "subject_execution":False}
        content[role] = raw
        by_role[role] = x
    need(set(content) - SAVED_ROLES == {"wrapper_checker","wrapper_manifest","wrapper_recipe","preparer_source","preparation_plan"} and
         len(SAVED_ROLES & set(content)) == 35 and BINARY_ROLES <= SAVED_ROLES, "thirty-five saved files and five fixed Git texts")
    need(identity(content["preparer_source"]) == PREPARER_PIN, "preparer source pin")
    need(identity(content["preparation_plan"]) == PLAN_PIN, "preparation plan pin")
    plan = strict_json(content["preparation_plan"])
    need(plan["schema"] == "heptakernel.public-wrapper-static-preparation-plan.v1", "plan schema")
    need(plan["source_root"] == str(SOURCE) and plan["destination_root"] == str(DEST), "plan roots")
    expected = {x["role"]:{"relative_path":"source-data/"+x["relative_path"],"identity":x["identity"]}
                for x in plan["copy_files"]}
    expected["preparer_source"] = {"relative_path":"prepare-wrapper-inputs.py","identity":PREPARER_PIN}
    expected["preparation_plan"] = {"relative_path":"frozen-preparation-plan.json","identity":PLAN_PIN}
    need(set(expected) == set(content) and len(expected) == 40, "complete fixed role table")
    need(sum(len(x) for x in content.values()) == 3067088, "complete fixed byte total")
    origins = {x["role"]:x for x in plan["source_materialization"]["input_role_origins"]}
    for role, row in by_role.items():
        need({"relative_path":row["relative_path"],"identity":row["identity"]} == expected[role], "exact plan entry: "+role)
        if role in SAVED_ROLES:
            need(row["existing_saved_copy"] == origins[role]["existing_saved_copy"], "fixed existing saved input pathname")
    for row in plan["host_pins"]:
        host_before[row["role"]] = host_read(row)
    need(len(host_before) == 4, "four fixed host reads")
    absent(CONTROL)
    fresh()
    payload_receipt = write_file(ROOT/"input-payload.json", data)
    os.mkdir(CONTROL,0o700)
    os.mkdir(SOURCE,0o700)
    os.mkdir(SOURCE/"inputs",0o700)
    for role in roles:
        target = CONTROL / expected[role]["relative_path"]
        written[role] = write_file(target, content[role])
    for role in roles:
        row = by_role[role]
        if role in SAVED_ROLES:
            raw, receipt = read_file(row["existing_saved_copy"],2*1024*1024,True,row["identity"])
            need(receipt == before[role] and raw == content[role], "original saved input complete afterread: "+role)
            after[role] = receipt
        else:
            need(identity(content[role]) == before[role]["identity"], "Git input data changed")
            after[role] = before[role]
    copies_after = {}
    for role in roles:
        raw, receipt = read_file(CONTROL/expected[role]["relative_path"],2*1024*1024,True,expected[role]["identity"])
        need(receipt == written[role] and raw == content[role], "destination complete afterread: "+role)
        copies_after[role] = receipt
    for row in plan["host_pins"]:
        now = host_read(row)
        need(now == host_before[row["role"]], "host complete afterread")
        host_after[row["role"]] = now
    own_after, own_after_receipt = read_file(SELF,128*1024,True,identity(own))
    need(own_after == own and own_after_receipt == own_receipt, "materializer source afterread")
    payload_after_raw, payload_after_receipt = read_file(ROOT/"input-payload.json",4*1024*1024,True,payload_pin)
    need(payload_after_raw == data and payload_after_receipt == payload_receipt,"complete payload file stable afterread")
    actual = set()
    for root, dirs, files in os.walk(CONTROL, followlinks=False):
        for name in dirs:
            z = no_symlinks(Path(root)/name)
            need(stat.S_ISDIR(z.st_mode) and stat.S_IMODE(z.st_mode) == 0o700,"directory metadata")
        for name in files:
            actual.add(str((Path(root)/name).relative_to(CONTROL)))
    need(actual == {x["relative_path"] for x in expected.values()}, "exact forty-file inventory")
    need(stat.S_IMODE(no_symlinks(CONTROL).st_mode) == 0o700, "control root final mode")
    fresh()
    report = {"schema":"heptakernel.wrapper-source-data-materialization.v1",
              "status":"FORTY_FIXED_FILES_MATERIALIZED_NO_PREPARER_AST_OR_CHECKER",
              "source_identity":identity(own),"payload_identity":payload_pin,
              "preparer_identity":PREPARER_PIN,"preparation_plan_identity":PLAN_PIN,
              "control_root":str(CONTROL),"future_destination_absent":str(DEST),
              "files":40,"bytes":3067088,"Git_text_files":5,"saved_original_files":35,"saved_original_bytes":2860916,
              "saved_original_text_files":26,"saved_object_files":9,"saved_object_bytes":476296,
              "before":before,"after":after,"written":written,"copies_after":copies_after,
              "host_before":host_before,"host_after":host_after,
              "materializer_source_before":own_receipt,"materializer_source_after":own_after_receipt,
              "payload_file":payload_receipt,"payload_file_after":payload_after_receipt,
              "all_40_data_identities_equal":True,
              "all_35_existing_file_stats_stable":True,"all_9_existing_object_stats_stable":True,"all_40_copy_stats_stable":True,
              "all_4_host_identities_stats_equal":True,"all_future_outputs_absent":True,
              "directories_mode":"0700","files_mode":"0600","atime_excluded":True,
              "complete_source_inventory":sorted(actual),"scope":SCOPE}
    receipt = write_json(ROOT/"materialization-report.json",report)
    print(json.dumps({"status":report["status"],"files":40,"bytes":3067088,"report":receipt["identity"],"scope":SCOPE},
                     sort_keys=True,separators=(",",":")),flush=True)

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--payload-bytes",type=int,required=True)
    parser.add_argument("--payload-sha256",required=True)
    parser.add_argument("--self-sha256",required=True)
    args = parser.parse_args()
    try:
        materialize(args)
    except BaseException as exc:
        failure = {"schema":"heptakernel.wrapper-source-data-materialization-failure.v1",
                   "status":"FAIL_NO_RETRY","exception":type(exc).__name__,"message":str(exc),
                   "traceback":traceback.format_exc(),"payload_identity":payload_pin,
                   "before":before,"after":after,"written":written,
                   "host_before":host_before,"host_after":host_after,"scope":SCOPE}
        try:
            write_json(ROOT/"failure.json",failure)
        except BaseException as secondary:
            failure["failure_record_write_error"] = repr(secondary)
        print(json.dumps(failure,sort_keys=True),file=sys.stderr,flush=True)
        raise SystemExit(1)
    finally:
        if old_tty is not None:
            termios.tcsetattr(0,termios.TCSANOW,old_tty)

if __name__ == "__main__":
    main()
