#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""New libexec-prefix campaign after two complete zero-subject failure campaigns."""
from pathlib import Path, PurePosixPath
import argparse, ast, base64, contextlib, ctypes, hashlib, json, os, re, resource
import signal, stat, struct, subprocess, sys, time, traceback, types
REQUEST_PATH = "validation/hia-hash-libexec-ci-8180/request.json"
CAMPAIGN = "hia-hash-components-8180-libexec-01"
MAX_TOTAL = 128 * 1024 * 1024
MAX_FILE = 64 * 1024 * 1024
OUTPUT_RESERVE = 32 * 1024 * 1024
MAX_STREAM = 8 * 1024 * 1024
ELF_HEADER = struct.Struct("<16sHHIQQQIHHHHHH")
SECTION = struct.Struct("<IIQQQQIIQQ")
SYMBOL = struct.Struct("<IBBHQQ")
FIXED_HELPERS = {"restorer":"1c4428deba4c90d10159d0b0e405b1edd75a105e","owner":"3a33f41f815cafc1950df46d5d1755093145ecba","frame":"9db079c9cea596c818119c425f3d9ce5ee15a585"}
COMPILER = {"bytes":810457,"sha256":"58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4","git_blob":"56a78bd57f33313b8ecbec3a87cf10794940956f"}
LIMITS = json.loads("{\"outer_seconds\":480,\"compiler_seconds\":120,\"GCC_seconds\":60,\"native_seconds\":60,\"cpu_seconds\":120,\"address_space_bytes\":2147483648,\"file_size_bytes\":8388608,\"core_bytes\":0,\"maximum_total_bytes\":134217728,\"maximum_member_bytes\":67108864,\"output_reserve_bytes\":33554432}")
EXPECTED = json.loads("{\"integer\":{\"source\":\"2de1565b62f4a73fddb6198f6d80e77289871ace\",\"fixture\":\"cc30d8fbd47fd34a40f26b4b9ca1eee70ca8a5b6\",\"stdout\":\"9f1c3b0747a0d241cf4ac784d81982957235835f\",\"stdout_bytes\":360,\"metadata\":\"c49873298efea0ef1ada3acde70041ce91394975\",\"headers\":{\"linux_hash_integer_reference.h\":\"1d15f2a417688076c7eb57236615ce861c73f7d9\"},\"metadata_shape\":{\"source_export_order\":[\"native_linux_hash_32_mix\",\"native_linux_hash_32_checked\",\"native_linux_hash_64_generic_checked\"],\"source_import_order\":[],\"exports\":{\"native_linux_hash_32_mix\":{\"parameters\":[3],\"result\":3,\"effects\":0,\"call_sites\":0,\"contract\":1},\"native_linux_hash_32_checked\":{\"parameters\":[3,3],\"result\":1,\"effects\":8,\"call_sites\":0,\"contract\":1},\"native_linux_hash_64_generic_checked\":{\"parameters\":[1,3],\"result\":1,\"effects\":8,\"call_sites\":0,\"contract\":1}},\"imports\":{}},\"profile\":{\"section\":\".hia.abi\",\"magic\":\"HIALVW01\",\"records\":3,\"external_calls\":0,\"contract\":1},\"summary\":{\"status\":\"PASS\",\"returns\":479625,\"raw32\":196728,\"checked32\":136296,\"checked64\":146601,\"linux_defined\":476728,\"adapter_invalid\":2897,\"valid32\":134912,\"invalid32\":1384,\"valid64\":145088,\"invalid64\":1513,\"wide64\":72606,\"truncating64\":70232,\"negative_controls\":5,\"groups\":[3081,262144,15744,198656],\"fingerprint\":\"5436f0118631dc59\",\"rng_final\":\"5e3e9dd33e9f3031\"}},\"byte\":{\"source\":\"53404e8993042bb9eaf05e4eaf5ba8e9aef03329\",\"fixture\":\"ceb80122f0adc0f3b1458d1329ba149915623568\",\"stdout\":\"074cb2c759647858e0c45c814e3c457f21b252c1\",\"stdout_bytes\":203120,\"metadata\":\"6e7fd52111e29557a90f1733d5549417568bda72\",\"headers\":{\"linux_jhash_reference.h\":\"631a782aadbb3d46c8e82dc7c46846d6086c04ab\",\"linux_jhash2_reference.h\":\"bfb91299ead0a351daff040b3a6156d94bad2573\"},\"metadata_shape\":{\"source_export_order\":[\"native_linux_jhash_checked\"],\"source_import_order\":[],\"exports\":{\"native_linux_jhash_checked\":{\"parameters\":[6,3,3],\"result\":1,\"effects\":10,\"call_sites\":0,\"contract\":1}},\"imports\":{}},\"profile\":{\"section\":\".hia.abi\",\"magic\":\"HIALVW01\",\"records\":1,\"external_calls\":0,\"contract\":1},\"summary\":{\"schema\":\"heptakernel.linux-jhash-checked-native.v1\",\"status\":\"NATIVE_REFERENCE_ORACLE_PASS\",\"vectors\":4032,\"ordinary_returns\":24192,\"short_returns\":35784,\"huge_short_returns\":336,\"ffi_zero_returns\":24,\"ffi_short_returns\":24,\"HIA_returns\":60360,\"Linux_reference_calls\":4040,\"bit_oracle_checks\":4032,\"negative_controls\":8,\"reference_bytes\":1077104,\"source_bytes_compared\":494075904,\"source_capacity\":8192,\"page_size\":4096,\"fingerprint\":\"299bdae3f639413c\"}}}")

def need(value, message):
    if not value:
        raise ValueError(message)

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def canonical_object(raw, metadata, config):
    """Check complete producer layout independently of metadata observation."""
    need(len(raw) >= 64 + 8 * 64, "short ELF object")
    header = ELF_HEADER.unpack_from(raw)
    headers_at = header[6]
    need(headers_at <= len(raw) and len(raw) - headers_at == 8 * 64, "section table extent")
    rows = [SECTION.unpack_from(raw, headers_at + i * 64) for i in range(8)]
    text_bytes = rows[1][5]
    need(0 < text_bytes <= len(raw) - 64, "text size")
    symbols_at = (64 + text_bytes + 7) & ~7
    order = metadata["source_export_order"] + metadata["source_import_order"]
    names = (b"\0.text\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0.rela.text\0"
             + config["section"].encode() + b"\0")
    strings = b"\0" + b"".join(name.encode("ascii") + b"\0" for name in order)
    symbol_bytes = (2 + len(order)) * 24
    strings_at = symbols_at + symbol_bytes
    names_at = strings_at + len(strings)
    reloc_at = (names_at + len(names) + 7) & ~7
    reloc_bytes = config["external_calls"] * 24
    metadata_at = reloc_at + reloc_bytes
    metadata_bytes = 32 + config["records"] * 320
    expected_end = metadata_at + metadata_bytes
    expected_header = ELF_HEADER.pack(b"\x7fELF\x02\x01\x01" + bytes(9),
        1, 62, 1, 0, 0, expected_end, 0, 64, 0, 0, 64, 8, 4)
    need(raw[:64] == expected_header and len(raw) == expected_end + 512, "canonical header and EOF")
    expected_rows = [
        (0,) * 10,
        (1, 1, 6, 0, 64, text_bytes, 0, 0, 16, 0),
        (7, 2, 0, 0, symbols_at, symbol_bytes, 3, 2, 8, 24),
        (15, 3, 0, 0, strings_at, len(strings), 0, 0, 1, 0),
        (23, 3, 0, 0, names_at, len(names), 0, 0, 1, 0),
        (33, 1, 0, 0, names_at + len(names), 0, 0, 0, 1, 0),
        (49, 4, 0, 0, reloc_at, reloc_bytes, 2, 1, 8, 24),
        (60, 1, 0, 0, metadata_at, metadata_bytes, 0, 0, 8, 0),
    ]
    need(rows == expected_rows, "canonical sections")
    need(raw[64 + text_bytes:symbols_at] == bytes(symbols_at - 64 - text_bytes)
         and raw[names_at + len(names):reloc_at] == bytes(reloc_at - names_at - len(names)), "padding")
    need(raw[strings_at:names_at] == strings and raw[names_at:names_at + len(names)] == names,
         "complete string tables")
    need(raw[symbols_at:symbols_at + 48] == bytes(24) + SYMBOL.pack(0, 3, 0, 1, 0, 0),
         "null and local section symbols")
    expected_metadata = bytearray(config["magic"].encode() + struct.pack("<3Q", 1, len(order), 320))
    offset, spans = 1, []
    for index, name in enumerate(order):
        symbol = SYMBOL.unpack_from(raw, symbols_at + (index + 2) * 24)
        exported = name in metadata["exports"]
        row = metadata["exports" if exported else "imports"][name]
        need(symbol[:4] == (offset, 18, 0, 1 if exported else 0), "canonical symbol identity")
        if exported:
            value, size = symbol[4:]
            need(size > 0 and value <= text_bytes and size <= text_bytes - value, "export span")
            spans.append((value, value + size, name))
        else:
            need(symbol[4:] == (0, 0), "undefined import value")
        params = row["parameters"]
        expected_metadata += struct.pack("<5Q", 2 if exported else 1, len(name), len(params), row["result"], row["effects"])
        expected_metadata += struct.pack("<16Q", *(params + [0] * (16 - len(params))))
        expected_metadata += name.encode().ljust(128, b"\0")
        expected_metadata += struct.pack("<3Q", index + 2, row["call_sites"], config["contract"])
        offset += len(name) + 1
    spans.sort()
    need(all(a[1] <= b[0] for a, b in zip(spans, spans[1:])), "export spans overlap")
    need(raw[metadata_at:expected_end] == expected_metadata, "complete canonical metadata")
    return {"complete_canonical_layout_checked": True, "complete_metadata_checked": True,
            "metadata": identity(bytes(expected_metadata)), "text": identity(raw[64:64 + text_bytes]),
            "export_spans": [{"name": n, "offset": a, "bytes": b - a} for a, b, n in spans]}

def owned_child_pids(owner_pid, deadline=None):
    if os.getpid() != owner_pid:
        raise RuntimeError("child ownership belongs to the original wrapper process")
    self_stat = Path("/proc/self/stat").read_text(encoding="ascii")
    if int(self_stat.split(" ", 1)[0]) != owner_pid:
        raise RuntimeError("procfs PID namespace agrees with the wrapper")
    scan_deadline = time.monotonic() + 1
    if deadline is not None:
        scan_deadline = min(scan_deadline, deadline)
    pids = set()
    tasks = sorted(Path("/proc/self/task").iterdir())
    if len(tasks) > 256:
        raise RuntimeError("bounded task inventory")
    for task in tasks:
        if time.monotonic() >= scan_deadline:
            raise TimeoutError("bounded direct-child inventory")
        if not task.name.isdecimal():
            raise RuntimeError("unexpected task identifier")
        try:
            words = (task / "children").read_text(encoding="ascii").split()
        except FileNotFoundError:
            continue
        if any(not word.isdecimal() or int(word) <= 0 for word in words):
            raise RuntimeError("malformed direct-child inventory")
        pids.update(map(int, words))
    # Some procfs implementations omit adopted children from task/children.
    # Read only numeric PID identity/PPID records. Signalling still requires
    # the separate pidfd and two stable PPID/start-time checks below.
    processes = sorted(path for path in Path("/proc").iterdir() if path.name.isdecimal())
    if len(processes) > 4096:
        raise RuntimeError("bounded numeric process inventory")
    for process in processes:
        if time.monotonic() >= scan_deadline:
            raise TimeoutError("bounded direct-child inventory")
        try:
            raw = (process / "stat").read_text(encoding="ascii")
        except (FileNotFoundError, ProcessLookupError):
            continue
        fields = raw[raw.rfind(")") + 2:].split()
        if raw.split(" ", 1)[0] != process.name or len(fields) < 20:
            raise RuntimeError("complete numeric process identity")
        if int(fields[1]) == owner_pid:
            pids.add(int(process.name))
    if len(pids) > 256:
        raise RuntimeError("bounded owned-child inventory")
    return sorted(pids)

def begin_child_ownership():
    owner = os.getpid()
    if not sys.platform.startswith("linux") or not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
        raise RuntimeError("Linux subreaper and pidfd ownership are required")
    if owned_child_pids(owner):
        raise RuntimeError("the dedicated wrapper must start without existing children")
    libc = ctypes.CDLL(None, use_errno=True)
    prctl = libc.prctl
    prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
    prctl.restype = ctypes.c_int
    previous = ctypes.c_int()
    if prctl(37, ctypes.addressof(previous), 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "PR_GET_CHILD_SUBREAPER")
    if previous.value != 0:
        raise RuntimeError("fresh dedicated wrapper subreaper state")
    if prctl(36, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "PR_SET_CHILD_SUBREAPER")
    current = ctypes.c_int()
    if prctl(37, ctypes.addressof(current), 0, 0, 0) != 0 or current.value != 1:
        raise RuntimeError("subreaper enablement was not confirmed")
    return {"owner_pid": owner, "previous_subreaper": previous.value,
            "subreaper_enabled": True, "initial_children": []}

def close_owned_descendants(ownership, timeout_seconds=10):
    result = {"closed": False, "status": "CLOSURE_UNKNOWN", "scope": "only direct children of this dedicated subreaper",
              "deadline_seconds": timeout_seconds, "signals": [], "reaped": [],
              "system_wide_process_name_matching": False}
    if not isinstance(ownership, dict) or ownership.get("subreaper_enabled") is not True:
        result["error"] = "no confirmed child ownership"
        return result
    owner = ownership.get("owner_pid")
    if type(owner) is not int or owner != os.getpid():
        result["error"] = "ownership is not this wrapper process"
        return result
    result["owner_pid"] = owner
    started = time.monotonic()
    deadline = started + timeout_seconds
    observed = set()
    empty_rounds = 0
    try:
        if not (0 < timeout_seconds <= 10):
            raise RuntimeError("bounded cleanup deadline")
        while time.monotonic() < deadline:
            no_waitable_children = False
            while True:
                try:
                    pid, status = os.waitpid(-1, os.WNOHANG)
                except ChildProcessError:
                    no_waitable_children = True
                    break
                if pid == 0:
                    break
                result["reaped"].append({"pid": pid, "wait_status": status,
                                         "exit_code": os.waitstatus_to_exitcode(status)})
                if len(result["reaped"]) > 256:
                    raise RuntimeError("bounded owned-child receipt")
            pids = owned_child_pids(owner, deadline)
            if not pids and no_waitable_children:
                empty_rounds += 1
                if empty_rounds == 2:
                    result["closed"] = True
                    result["status"] = "ALL_OWNED_CHILDREN_TERMINATED_AND_REAPED"
                    break
                time.sleep(0.01)
                continue
            empty_rounds = 0
            for pid in pids:
                if time.monotonic() >= deadline:
                    raise TimeoutError("owned descendant cleanup deadline")
                fd = None
                try:
                    stat_path = Path("/proc") / str(pid) / "stat"
                    before = stat_path.read_text(encoding="ascii")
                    tail = before[before.rfind(")") + 2:].split()
                    if len(tail) < 20 or int(tail[1]) != owner:
                        raise RuntimeError("child is not owned by this wrapper")
                    start_ticks = int(tail[19])
                    key = (pid, start_ticks)
                    observed.add(key)
                    if len(observed) > 256:
                        raise RuntimeError("bounded owned-child identity set")
                    fd = os.pidfd_open(pid, 0)
                    after = stat_path.read_text(encoding="ascii")
                    after_tail = after[after.rfind(")") + 2:].split()
                    if len(after_tail) < 20 or int(after_tail[1]) != owner or int(after_tail[19]) != start_ticks:
                        raise RuntimeError("stable direct-child identity around pidfd open")
                    if not any(row["pid"] == pid and row["start_ticks"] == start_ticks
                               for row in result["signals"]):
                        signal.pidfd_send_signal(fd, signal.SIGKILL, None, 0)
                        result["signals"].append({"pid": pid, "start_ticks": start_ticks,
                                                  "signal": int(signal.SIGKILL),
                                                  "pidfd_and_parent_verified": True})
                except (FileNotFoundError, ProcessLookupError):
                    pass
                finally:
                    if fd is not None:
                        os.close(fd)
            time.sleep(0.01)
        if not result["closed"]:
            raise TimeoutError("owned descendants did not all terminate and reap")
    except BaseException as error:
        result["error"] = {"type": type(error).__name__, "message": str(error)}
        result["status"] = "CLOSURE_UNKNOWN"
    result["seconds"] = round(time.monotonic() - started, 6)
    return result

def wrapper_stop_signal(signum, _frame):
    raise InterruptedError("wrapper interrupted by signal " + str(signum))


def exact_id(row):
    need(type(row) is dict, "identity object")
    need(type(row.get("bytes")) is int and 0 <= row["bytes"] <= MAX_FILE, "identity size")
    for key, width in (("sha256", 64), ("git_blob", 40)):
        need(type(row.get(key)) is str and re.fullmatch("[0-9a-f]{%d}" % width, row[key]), "identity digest")
    return {key: row[key] for key in ("bytes", "sha256", "git_blob")}

def read_whole(path):
    path = Path(path)
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and not path.is_symlink() and before.st_size <= MAX_FILE, "bounded regular file: " + str(path))
    raw = path.read_bytes()
    after = path.lstat()
    need((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) ==
         (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns), "stable complete read: " + str(path))
    return raw, {"path": str(path), "canonical_path": str(path.resolve(strict=True)),
                 "mode": stat.S_IMODE(before.st_mode), **identity(raw)}

def json_data(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            need(key not in result, "duplicate JSON key")
            result[key] = value
        return result
    def constant(value):
        raise ValueError("non-finite JSON constant: " + value)
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)

def relative(name):
    need(type(name) is str and name and "\\" not in name and "\0" not in name, "relative path text")
    part = PurePosixPath(name)
    need(not part.is_absolute() and part.as_posix() == name and all(x not in ("", ".", "..") for x in part.parts), "safe relative path")
    return part

def under(root, name):
    path = root
    for part in relative(name).parts:
        path = path / part
        need(not path.is_symlink(), "no input symlink: " + str(path))
    need(path.resolve(strict=True) == path, "canonical input path")
    return path

def tree_rows(root, full=False):
    rows = {}
    if not root.exists():
        need(not root.is_symlink(), "no output symlink")
        return rows
    need(root.is_dir() and not root.is_symlink() and root.resolve(strict=True) == root, "canonical output root")
    for path in sorted(root.rglob("*")):
        st = path.lstat()
        need(not path.is_symlink(), "no output symlink")
        if stat.S_ISDIR(st.st_mode):
            continue
        need(stat.S_ISREG(st.st_mode) and st.st_size <= MAX_FILE, "regular output within member cap")
        if full:
            row = read_whole(path)[1]
        else:
            row = {"path": str(path), "canonical_path": str(path), "mode": stat.S_IMODE(st.st_mode), "bytes": st.st_size}
        rows[str(path)] = row
        need(len(rows) <= 512, "bounded output inventory")
    return rows

def charge(ctx, pending=0, working=True):
    need(type(pending) is int and pending >= 0, "pending bytes")
    if working:
        need(time.monotonic() < ctx["work_deadline"], "work deadline reserves cleanup")
    rows = {}
    for key, fixed in ctx["charged_inputs"].items():
        path = Path(key)
        st = path.lstat()
        need(stat.S_ISREG(st.st_mode) and not path.is_symlink() and path.resolve(strict=True) == path, "current charged input")
        need(st.st_size == fixed["bytes"] and stat.S_IMODE(st.st_mode) == fixed["mode"], "current input size/mode")
        rows[key] = {"bytes": st.st_size, "mode": stat.S_IMODE(st.st_mode)}
    for key, row in tree_rows(ctx["output"]).items():
        need(key not in rows, "disjoint output and selected inputs")
        rows[key] = row
    physical = sum(row["bytes"] for row in rows.values())
    total = physical + pending + OUTPUT_RESERVE
    need(total <= MAX_TOTAL, "selected-input/output budget plus32MiB reserve")
    ctx["peak_with_reserve"] = max(ctx.get("peak_with_reserve", 0), total)
    return {"physical_files": len(rows), "physical_bytes": physical, "pending_bytes": pending,
            "output_reserve_bytes": OUTPUT_RESERVE, "total_with_reserve": total,
            "maximum_total_bytes": MAX_TOTAL, "maximum_member_bytes": MAX_FILE,
            "scope": "Selected repository paths, complete output tree and six actual tool files; same canonical path only. Excludes .git and unselected runner SDK. Admission reserve, not a filesystem quota."}

def put(ctx, name, raw, mode=0o600, working=True):
    need(type(raw) is bytes and len(raw) <= MAX_FILE, "bounded byte output")
    target = ctx["output"].joinpath(*relative(name).parts)
    need(not target.exists() and not target.is_symlink(), "fresh output file: " + name)
    charge(ctx, len(raw), working)
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with target.open("xb") as stream:
        need(stream.write(raw) == len(raw), "complete new write")
    target.chmod(mode)
    saved, row = read_whole(target)
    need(saved == raw and row["mode"] == mode, "complete output readback")
    charge(ctx, working=working)
    return row

def put_json(ctx, name, value, working=True):
    raw = (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
    need(len(raw) <= MAX_STREAM, "JSON receipt at most8MiB")
    return put(ctx, name, raw, working=working)

def functions_in(raw):
    text = raw.decode("utf-8")
    tree = ast.parse(text)
    return {node.name: ast.get_source_segment(text, node) for node in tree.body if isinstance(node, ast.FunctionDef)}

def child_limits():
    resource.setrlimit(resource.RLIMIT_CPU, (120, 120))
    resource.setrlimit(resource.RLIMIT_AS, (2 * 1024 ** 3, 2 * 1024 ** 3))
    resource.setrlimit(resource.RLIMIT_FSIZE, (8 * 1024 ** 2, 8 * 1024 ** 2))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))



def verify_prior_tool_resolution(raw):
    fixed = {
        "prior_tool_runner": "54e158e79ba016f1a2979f4183a6bc07fff534a2",
        "prior_tool_request": "cde4f1e2969934cb24c773ad562fe140bfc284d8",
        "prior_tool_workflow": "a5e20b79b854f01009bec4f9d3ebae6e91a60553",
        "prior_tool_run": "2080735427ed18175f4ba411c802c03b099818dd",
        "prior_tool_jobs": "9f7b47d138b77ffe2a4baff406332fd8bbbb4db6",
        "prior_tool_byte_report": "5f21e127a16a6204a0c9ccec8e25d027912bce92",
        "prior_tool_byte_log": "7060d3f49c27b876abd8b4f6b612ccabca784ac4",
        "prior_tool_integer_report": "f8902aaa8b5f73ffa10d44b22d6091dd0e997153",
        "prior_tool_integer_log": "924e0c5d69659539c36a8facf6a8511c59bd2d63",
    }
    for role, blob in fixed.items():
        need(identity(raw[role])["git_blob"] == blob, "whole fixed tool-resolution original: " + role)
    run = json_data(raw["prior_tool_run"])
    jobs = json_data(raw["prior_tool_jobs"])
    head = "8a8ceafbbdf645d0cf12f0919d6211d641aa5423"
    need(run["id"] == 50420577186 and run["head_sha"] == head and
         run["head_branch"] == "codex/hia-shared-vm-8180" and
         run["path"] == ".github/workflows/hia-hash-tool-resolution-once.yml" and
         run["run_attempt"] == 1 and run["event"] == "push" and
         run["repository"]["full_name"] == "TrillionniumFoundation/HeptaKernel" and
         run["status"] == "completed" and run["conclusion"] == "failure",
         "complete original tool-resolution run failed")
    need(jobs["total_count"] == 2 and len(jobs["jobs"]) == 2 and
         {x["id"] for x in jobs["jobs"]} == {155569594854, 155569595226},
         "complete original two-job response")
    evidence = {}
    for component, job_id in (("byte", 155569594854), ("integer", 155569595226)):
        job = next(x for x in jobs["jobs"] if x["id"] == job_id)
        need(job["run_id"] == run["id"] and job["head_sha"] == head and
             job["run_attempt"] == 1 and job["name"] == "finite-component (" + component + ")" and
             job["status"] == "completed" and job["conclusion"] == "failure" and
             type(job["runner_id"]) is int and job["runner_id"] > 0,
             "original component job failed on its assigned runner")
        step_names = [
            "Check out the exact source and selected immutable compiler transports",
            "Verify the exact clean source commit",
            "Run the bounded fresh component validation",
            "Recheck the exact tracked sources",
            "Read complete saved outputs into bounded immutable log chunks",
            "Preserve the complete original scene and all failures",
        ]
        selected_steps = [x for x in job["steps"] if x["name"] in step_names]
        need([x["name"] for x in selected_steps] == step_names and
             [x["conclusion"] for x in selected_steps] ==
             ["success", "success", "failure", "success", "success", "success"] and
             all(x["status"] == "completed" for x in job["steps"]),
             "original failed subject step and successful complete preservation")
        report_raw = raw["prior_tool_" + component + "_report"]
        report = json_data(report_raw)
        zero = {"GCC": 0, "compiler": 0, "native": 0}
        need(report["schema"] == "heptakernel.hia-hash-components-ci-result.v1" and
             report["status"] == "FAIL" and report["component"] == component and
             report["subject_attempts"] == zero and report["subject_launches"] == zero and
             report["commands"] == [] and report["final_ownership_closure"] ==
             {"closed": True, "reaped": [], "signals": [], "status": "NO_SUBJECT_ATTEMPTED"} and
             all(report[x] is None for x in ("object", "native", "linked", "restoration")) and
             report["error"] == {
                 "message": "[Errno 2] No such file or directory: '/usr/lib/gcc/x86_64-linux-gnu/13/cc1'",
                 "type": "FileNotFoundError"} and
             report["github"] == {"GITHUB_JOB": "finite-component", "GITHUB_RUN_ATTEMPT": "1",
                 "GITHUB_RUN_ID": "50420577186", "GITHUB_SHA": head},
             "prior tool-resolution failed before any subject attempt")
        log_raw = raw["prior_tool_" + component + "_log"]
        need(len(log_raw) <= 1024 * 1024, "bounded whole original job log")
        frames = []
        for line in log_raw.decode("utf-8").splitlines():
            match = re.fullmatch(r"\d{4}-\d{2}-\d{2}T[^ ]+Z (HEPTAKERNEL_READBACK_[A-Z_]+) (.*)", line)
            if match:
                frames.append((match.group(1), json_data(match.group(2).encode("utf-8"))))
        need([x[0] for x in frames] == [
             "HEPTAKERNEL_READBACK_BEGIN", "HEPTAKERNEL_READBACK_PART",
             "HEPTAKERNEL_READBACK_END", "HEPTAKERNEL_READBACK_MISSING",
             "HEPTAKERNEL_READBACK_MISSING"], "whole original report and two absent executable files")
        begin, part, end, missing_object, missing_native = [x[1] for x in frames]
        ident = identity(report_raw)
        need(begin == end == {"chunks": 1, "component": component,
             "identity": ident, "name": "report.json"} and
             set(part) == {"base64", "component", "index", "name", "offset", "sha256"} and
             part["component"] == component and part["name"] == "report.json" and
             part["index"] == 0 and part["offset"] == 0 and part["sha256"] == ident["sha256"],
             "complete original report readback frame metadata")
        need(base64.b64decode(part["base64"], validate=True) == report_raw and
             base64.b64encode(report_raw).decode("ascii") == part["base64"] and
             missing_object == {"component": component, "name": "subject.o"} and
             missing_native == {"component": component, "name": "native"},
             "all original report bytes and exact missing outputs")
        evidence[component] = {"job_id": job_id, "report": ident, "full_job_log": identity(log_raw),
            "subject_attempts": zero, "subject_launches": zero,
            "ownership_closed": True, "original_job_rerun": False}
    need(os.environ.get("GITHUB_RUN_ID") not in ("50410900707", "50420577186") and
         os.environ.get("GITHUB_SHA") not in
             ("086e92c723952ec2a6ea9015a969922bfa8d474c", head),
         "new run and source commit; no original rerun")
    return {"status": "BOTH_ORIGINAL_TOOL_RESOLUTION_JOBS_CLOSED_WITH_ZERO_SUBJECT_ATTEMPTS",
        "run_id": run["id"], "head_sha": head, "attempt": 1,
        "complete_run": identity(raw["prior_tool_run"]),
        "complete_jobs": identity(raw["prior_tool_jobs"]), "components": evidence,
        "prior_source_inputs": {role: identity(raw[role]) for role in
            ("prior_tool_runner", "prior_tool_request", "prior_tool_workflow")}}


def admit(ctx, repo, component):
    request_raw, request_row = read_whole(under(repo, REQUEST_PATH))
    env_id = {"bytes": int(os.environ["HEPTAKERNEL_REQUEST_BYTES"]),
              "sha256": os.environ["HEPTAKERNEL_REQUEST_SHA256"],
              "git_blob": os.environ["HEPTAKERNEL_REQUEST_GIT_BLOB"]}
    need(identity(request_raw) == exact_id(env_id), "whole externally pinned request")
    request = json_data(request_raw)
    need(request["schema"] == "heptakernel.hia-hash-components-ci-request.v3", "request schema")
    need(request["campaign"] == CAMPAIGN, "fresh tool-resolution campaign")
    need(set(request["components"]) == {"integer", "byte"}, "only the two components with closed zero-subject preflight failures")
    need(request["limits"] == LIMITS and all(type(x) is int for x in request["limits"].values()), "fixed resource limits")
    need(type(request["files"]) is dict and "runner" in request["files"], "complete input map")
    for row in request["files"].values():
        need(set(row) == {"path", "mode", "bytes", "sha256", "git_blob"}, "exact file row")
        relative(row["path"])
        exact_id(row)
        need(type(row["mode"]) is int and row["mode"] == 0o644, "checkout source mode0644")
    choice = request["components"][component]
    wanted = EXPECTED[component]
    need(set(choice) == {"source", "fixture", "headers", "expected_stdout", "expected_metadata", "metadata", "profile", "expected_summary"}, "component fields")
    canonical_json = lambda x: json.dumps(x, sort_keys=True, separators=(",", ":"), allow_nan=False)
    need(canonical_json(choice["metadata"]) == canonical_json(wanted["metadata_shape"]) and
         canonical_json(choice["profile"]) == canonical_json(wanted["profile"]) and
         canonical_json(choice["expected_summary"]) == canonical_json(wanted["summary"]), "fixed metadata and summary shapes")
    roles = ["runner", "restorer", "owner", "frame", "archive_manifest", "original_report",
             "prior_integer_zero_subject_report", "prior_byte_zero_subject_report",
             "prior_tool_runner", "prior_tool_request", "prior_tool_workflow",
             "prior_tool_run", "prior_tool_jobs", "prior_tool_byte_report", "prior_tool_byte_log",
             "prior_tool_integer_report", "prior_tool_integer_log"] + ["archive_part/%02d" % i for i in range(16)]
    roles += [choice[key] for key in ("source", "fixture", "expected_stdout", "expected_metadata")]
    need(type(choice["headers"]) is list and len(choice["headers"]) == len(wanted["headers"]), "complete reference header count")
    names = set()
    for row in choice["headers"]:
        need(set(row) == {"role", "name"} and row["name"] in wanted["headers"] and row["name"] not in names, "fixed reference header")
        need(PurePosixPath(row["name"]).name == row["name"], "header basename")
        names.add(row["name"])
        roles.append(row["role"])
    need(len(roles) == len(set(roles)), "distinct selected roles")
    selected, raw = {}, {}
    for role in roles:
        spec = request["files"][role]
        path = under(repo, spec["path"])
        data, row = read_whole(path)
        need(exact_id(row) == exact_id(spec) and row["mode"] == spec["mode"], "whole input and mode: " + role)
        selected[role], raw[role] = row, data
        old = ctx["charged_inputs"].setdefault(str(path), row)
        need(old == row, "same physical path has one identity")
    ctx["charged_inputs"][str(repo / REQUEST_PATH)] = request_row
    need(Path(__file__).resolve(strict=True) == Path(selected["runner"]["path"]), "executing pinned runner")
    for role, fixed in FIXED_HELPERS.items():
        need(selected[role]["git_blob"] == fixed, "exact historical helper")
    for key, field in (("source", "source"), ("fixture", "fixture"), ("expected_stdout", "stdout"), ("expected_metadata", "metadata")):
        need(selected[choice[key]]["git_blob"] == wanted[field], "fixed component file: " + key)
    for row in choice["headers"]:
        need(selected[row["role"]]["git_blob"] == wanted["headers"][row["name"]], "whole reference header")
    zero_counts = {"compiler": 0, "GCC": 0, "native": 0}
    for prior_component, prior_blob in (
            ("integer", "b7bb4901597c36406b4fdbacba28e1a0c95fda2e"),
            ("byte", "11bcf62e9673f5f645c083ebb1cdd6eeb8f3cefe")):
        prior_role = "prior_" + prior_component + "_zero_subject_report"
        need(selected[prior_role]["git_blob"] == prior_blob, "complete original preflight failure")
        prior = json_data(raw[prior_role])
        need(prior["status"] == "FAIL" and prior["component"] == prior_component and
             prior["subject_attempts"] == zero_counts and prior["subject_launches"] == zero_counts and
             prior["commands"] == [] and prior["final_ownership_closure"] ==
             {"closed": True, "reaped": [], "signals": [], "status": "NO_SUBJECT_ATTEMPTED"} and
             prior["github"] == {"GITHUB_JOB": "finite-component", "GITHUB_RUN_ATTEMPT": "1",
                                "GITHUB_RUN_ID": "50410900707", "GITHUB_SHA": "086e92c723952ec2a6ea9015a969922bfa8d474c"},
             "original failure closed before any subject; no started or unknown run is replayed")
    ctx["prior_tool_resolution_failure"] = verify_prior_tool_resolution(raw)
    own_defs = functions_in(raw["runner"])
    for role, names in (("owner", ["owned_child_pids", "begin_child_ownership", "close_owned_descendants", "wrapper_stop_signal"]),
                        ("frame", ["need", "identity", "canonical_object"])):
        original_defs = functions_in(raw[role])
        for name in names:
            need(own_defs[name] == original_defs[name], "whole original function unchanged: " + name)
    manifest = json_data(raw["archive_manifest"])
    parts = sorted(manifest["parts"], key=lambda row: row["raw_offset"])
    need(len(parts) == 16, "sixteen original archive parts")
    for number, row in enumerate(parts):
        current = selected["archive_part/%02d" % number]
        need(Path(current["path"]) == repo.joinpath(*relative(row["path"]).parts) and
             exact_id(current) == {"bytes": row["bytes"], "sha256": row["sha256"], "git_blob": row["sha"]}, "original complete part map")
    tools = {}
    need(request["host_tools"] == {"gcc": "/usr/bin/gcc", "cc1": "{gcc_libexec}/cc1",
         "as": "/usr/bin/as", "collect2": "{gcc_libexec}/collect2", "ld": "/usr/bin/ld"},
         "exact filesystem-only GCC-major tool resolution policy")
    gcc_path = Path(request["host_tools"]["gcc"]).resolve(strict=True)
    gcc_match = re.fullmatch(r"(?:x86_64-linux-gnu-)?gcc-([1-9][0-9]{0,2})", gcc_path.name)
    need(gcc_match is not None, "resolved GCC filename contains a canonical major")
    major = gcc_match.group(1)
    need(request["gcc_libexec_prefix"] == "/usr/libexec/gcc/x86_64-linux-gnu",
         "Ubuntu 24.04 native GCC libexec directory, not its library directory")
    libexec = Path(request["gcc_libexec_prefix"]) / major
    paths = {**request["host_tools"], "gcc": str(gcc_path), "cc1": str(libexec / "cc1"),
             "collect2": str(libexec / "collect2"), "python": sys.executable}
    for name, value in paths.items():
        need(type(value) is str and Path(value).is_absolute(), "absolute derived host tool path")
        path = Path(value).resolve(strict=True)
        data, row = read_whole(path)
        need(len(data) >= 64 and data[:7] == b"\x7fELF\x02\x01\x01" and struct.unpack_from("<H", data, 18)[0] == 62, "x86-64 host tool")
        need(row["mode"] & 0o111, "executable host tool")
        row = {**row, "requested_path": request["host_tools"].get(name, sys.executable),
               "resolved_request_path": value}
        tools[name] = row
        ctx["charged_inputs"][str(path)] = {key: row[key] for key in ("path", "canonical_path", "mode", "bytes", "sha256", "git_blob")}
    need(Path(request["host_tools"]["gcc"]).resolve(strict=True) == gcc_path,
         "GCC driver symlink unchanged during admission")
    need(Path(tools["cc1"]["path"]) == libexec / "cc1" and Path(tools["collect2"]["path"]) == libexec / "collect2",
         "resolved GCC major agrees with selected libexec directory")
    ctx["tool_resolution"] = {"canonical_gcc": str(gcc_path), "major": major,
        "libexec": str(libexec), "discovery_subprocesses": 0}
    stdout = raw[choice["expected_stdout"]]
    need(len(stdout) == wanted["stdout_bytes"] and stdout.endswith(b"\n"), "complete fixed expected stdout")
    need(canonical_json(json_data(stdout.splitlines()[-1])) == canonical_json(choice["expected_summary"]), "independent expected summary binding")
    metadata_text = raw[choice["expected_metadata"]].decode("ascii")
    need(re.fullmatch(r"[0-9a-f]+\n", metadata_text) is not None, "canonical metadata hex")
    expected_metadata = bytes.fromhex(metadata_text.strip())
    need(len(expected_metadata) == 32 + 320 * choice["profile"]["records"], "whole metadata length")
    ctx.update(request=request, request_row=request_row, selected=selected, raw_inputs=raw,
               component=component, choice=choice, tools=tools, expected_stdout=stdout, expected_metadata=expected_metadata)
    put_json(ctx, "admission.json", {"schema":"heptakernel.hia-hash-components-ci-admission.v1",
       "status":"SELECTED_INPUTS_AND_NEW_HOST_OBSERVED", "component":component, "request":request_row,
       "inputs":selected, "tools":tools, "gcc_major_from_resolved_filename":major,
       "libexec_directory":str(libexec), "tool_discovery_subprocesses":0,
       "prior_zero_subject_reports":{c:selected["prior_"+c+"_zero_subject_report"] for c in ("integer","byte")},
       "historical_helpers_unchanged":True,
       "old_host_identity_reused":False, "budget":charge(ctx), "subject_calls":0})
    return request



def elf_view(raw, expected_type):
    need(len(raw) >= 64, "ELF header length")
    def bounds(offset, size):
        need(type(offset) is int and type(size) is int and offset >= 0 and size >= 0 and offset + size <= len(raw), "ELF bounds")
    def number(fmt, offset):
        bounds(offset, struct.calcsize(fmt))
        value = struct.unpack_from(fmt, raw, offset)[0]
        need(value <= (1 << 53) - 1, "safe ELF integer")
        return value
    u16 = lambda p: number("<H", p)
    u32 = lambda p: number("<I", p)
    u64 = lambda p: number("<Q", p)
    need(raw[:7] == b"\x7fELF\x02\x01\x01" and u16(16) == expected_type and u16(18) == 62 and u32(20) == 1, "ELF64 x86-64 identity")
    need(u16(52) == 64 and u16(58) == 64, "ELF fixed header sizes")
    offset, count, names_index = u64(40), u16(60), u16(62)
    need(0 < count <= 4096 and names_index < count, "section count")
    bounds(offset, count * 64)
    rows = []
    for index in range(count):
        p = offset + index * 64
        row = {"index":index, "no":u32(p), "type":u32(p+4), "flags":u64(p+8),
               "address":u64(p+16), "offset":u64(p+24), "bytes":u64(p+32),
               "link":u32(p+40), "stride":u64(p+56)}
        if row["type"] != 8:
            bounds(row["offset"], row["bytes"])
        rows.append(row)
    def string(section, at):
        need(section["type"] == 3 and at < section["bytes"], "ELF string offset")
        start, limit = section["offset"] + at, section["offset"] + section["bytes"]
        end = raw.find(b"\0", start, limit)
        need(end >= start, "terminated ELF string")
        return raw[start:end].decode("ascii")
    sections = {}
    for row in rows:
        row["name"] = string(rows[names_index], row["no"])
        need(row["name"] not in sections, "unique ELF section names")
        sections[row["name"]] = row
    table = sections.get(".symtab")
    need(table is not None and table["type"] == 2 and table["flags"] == 0 and table["stride"] == 24 and
         table["bytes"] % 24 == 0 and table["link"] < count, "static complete symbol table")
    symbols = {}
    for index in range(table["bytes"] // 24):
        p = table["offset"] + index * 24
        name, info, section = string(rows[table["link"]], u32(p)), raw[p+4], u16(p+6)
        if name and info >> 4 == 1 and section != 0:
            need(name not in symbols, "unique defined global symbol")
            symbols[name] = {"name":name, "info":info, "section":section, "value":u64(p+8), "bytes":u64(p+16)}
    return {"raw":raw,"rows":rows,"sections":sections,"symbols":symbols,"u16":u16,"u32":u32,"u64":u64,"bounds":bounds}



def verify_linked(object_raw, native_raw, canonical, expected_metadata, metadata):
    original, native = elf_view(object_raw, 1), elf_view(native_raw, 2)
    ot, nt = original["sections"].get(".text"), native["sections"].get(".text")
    om, nm = original["sections"].get(".hia.abi"), native["sections"].get(".hia.abi")
    need(all(x is not None and x["type"] == 1 for x in (ot,nt,om,nm)) and ot["flags"] == 6 and nt["flags"] & 7 == 6, "PROGBITS text and metadata sections")
    need(ot["bytes"] == canonical["text"]["bytes"], "entire canonical text size")
    spans = {row["name"]:row for row in canonical["export_spans"]}
    anchors, bases = [], []
    for name in metadata["source_export_order"]:
        a, b = original["symbols"].get(name), native["symbols"].get(name)
        need(a is not None and b is not None and a["info"] == b["info"] == 18 and
             a["section"] == ot["index"] and b["section"] == nt["index"], "export function identity")
        need(a["value"] == spans[name]["offset"] and a["bytes"] == b["bytes"] == spans[name]["bytes"], "complete canonical export anchor")
        bases.append(b["value"] - a["value"])
        anchors.append({"name":name,"object":a,"native":b})
    need(bases and all(base == bases[0] for base in bases), "one complete object placement")
    start = nt["offset"] + bases[0] - nt["address"]
    need(start >= nt["offset"] and start + ot["bytes"] <= nt["offset"] + nt["bytes"], "whole HIA text within native text")
    text = object_raw[ot["offset"]:ot["offset"]+ot["bytes"]]
    linked = native_raw[start:start+ot["bytes"]]
    need(text == linked and identity(text) == canonical["text"], "every original HIA text byte")
    need(not any(row["type"] in (4,9) and row["bytes"] for row in original["rows"]), "no object relocations")
    need(om["flags"] == nm["flags"] == 0 and om["bytes"] == nm["bytes"] == len(expected_metadata), "complete metadata dimensions")
    object_metadata = object_raw[om["offset"]:om["offset"]+om["bytes"]]
    linked_metadata = native_raw[nm["offset"]:nm["offset"]+nm["bytes"]]
    need(object_metadata == linked_metadata == expected_metadata and identity(object_metadata) == canonical["metadata"], "all metadata bytes preserved")
    ph, number, stride = native["u64"](32), native["u16"](56), native["u16"](54)
    need(stride == 56 and 0 < number <= 4096, "program header dimensions")
    native["bounds"](ph, number * stride)
    stack = [native["u32"](ph+i*stride+4) for i in range(number) if native["u32"](ph+i*stride) == 0x6474e551]
    need(len(stack) == 1 and stack[0] & 1 == 0, "nonexecutable GNU stack")
    return {"schema":"heptakernel.hia-hash-components-linked-bytes.v1","status":"COMPLETE_LINKED_TEXT_AND_METADATA_PASS",
       "object":identity(object_raw),"native":identity(native_raw),"whole_HIA_text":identity(linked),
       "complete_metadata":identity(linked_metadata),"export_anchors":anchors,"native_HIA_text_address":bases[0],
       "external_relocations":0,"nonexecutable_stack":True,"reader_scope":"Pure saved-byte adaptation of625b10c8; no objdump, linker, Analyzer or native call."}



def invoke(ctx, label, kind, argv, timeout_seconds, stdin_bytes=None):
    need(kind in ("compiler","GCC","native") and ctx["attempts"][kind] < (2 if kind == "compiler" else 1), "fixed command-count ceiling")
    charge(ctx)
    remaining = min(float(timeout_seconds), ctx["work_deadline"] - time.monotonic())
    need(remaining > 0, "time remaining before launch")
    environment = {"PATH":"", "LC_ALL":"C"} if kind == "compiler" else {
        "PATH":"/usr/bin:/bin", "LC_ALL":"C", "LANG":"C", "TMPDIR":str(ctx["output"]/"tmp")}
    row = {"label":label,"kind":kind,"argv":argv,"cwd":str(ctx["output"]),"environment":environment,
           "requested_timeout_seconds":timeout_seconds,"actual_wait_limit_seconds":remaining,
           "stdin":identity(stdin_bytes) if stdin_bytes is not None else None,
           "launched":False,"exit_code":None,"status":"PREPARED"}
    ctx["commands"].append(row)
    put_json(ctx, "commands/"+label+".start.json", row)
    stdout = ctx["output"]/("streams/"+label+".stdout")
    stderr = ctx["output"]/("streams/"+label+".stderr")
    stdout.parent.mkdir(mode=0o700, exist_ok=True)
    process, error = None, None
    started = time.monotonic()
    try:
        with stdout.open("xb") as out, stderr.open("xb") as err:
            ctx["attempts"][kind] += 1
            row["popen_attempted"] = True
            process = subprocess.Popen(argv, cwd=ctx["output"], env=environment,
                stdin=subprocess.PIPE if stdin_bytes is not None else subprocess.DEVNULL,
                stdout=out, stderr=err, close_fds=True, start_new_session=True, preexec_fn=child_limits)
            ctx["counts"][kind] += 1
            row.update(launched=True, pid=process.pid, status="LAUNCHED")
            put_json(ctx, "commands/"+label+".launched.json", row)
            process.communicate(stdin_bytes, timeout=remaining)
            row["exit_code"] = process.returncode
    except BaseException as exc:
        error = exc
        row["error"] = {"type":type(exc).__name__,"message":str(exc)[:2000]}
    finally:
        if process is not None and process.stdin is not None:
            try:
                process.stdin.close()
            except (OSError, ValueError):
                pass
        seconds_left = ctx["outer_deadline"] - time.monotonic()
        closure = close_owned_descendants(ctx["ownership"], min(10.0, max(0.001, seconds_left)))
        ctx["last_closure"] = closure
        row["closure"] = closure
        if process is not None and row["exit_code"] is None:
            matches = [x for x in closure["reaped"] if x["pid"] == process.pid]
            if matches:
                row["exit_code"] = matches[0]["exit_code"]
            elif process.returncode is not None:
                row["exit_code"] = process.returncode
        row["elapsed_seconds"] = round(time.monotonic()-started, 6)
    need(closure["closed"], "owned-child closure unknown: "+label)
    for name, path in (("stdout",stdout),("stderr",stderr)):
        if path.exists():
            raw, observed = read_whole(path)
            need(len(raw) <= MAX_STREAM, "original stream bound")
            row[name] = observed
    row["status"] = "PASS" if error is None and row["exit_code"] == 0 and row.get("stderr",{}).get("bytes") == 0 and not closure["signals"] and not closure["reaped"] else "FAIL"
    put_json(ctx, "commands/"+label+".result.json", row, working=False)
    charge(ctx)
    if error is not None:
        raise error
    need(row["status"] == "PASS" and row["stderr"]["bytes"] == 0, "original command failed or emitted stderr: "+label)
    return read_whole(stdout)[0], row

def restore_original(ctx, repo):
    raw = ctx["raw_inputs"]["restorer"]
    namespace = {"__name__":"fixed_original_views_restorer", "__file__":ctx["selected"]["restorer"]["path"]}
    exec(compile(raw, namespace["__file__"], "exec"), namespace)
    need(ctx["selected"]["archive_manifest"]["path"] == str(repo/namespace["ARCHIVE_MANIFEST"]) and
         ctx["selected"]["original_report"]["path"] == str(repo/namespace["ORIGINAL_REPORT"]), "restorer reads only charged fixed archive inputs")
    charge(ctx)
    root = ctx["output"]/"restored"
    need(not root.exists(), "fresh restoration root")
    saved_argv = sys.argv
    ctx["restoration_started"] = True
    try:
        with (ctx["output"]/"restoration.stdout").open("x", encoding="utf-8") as out, (ctx["output"]/"restoration.stderr").open("x", encoding="utf-8") as err:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                sys.argv = [namespace["__file__"], "--repo", str(repo), "--output", str(root)]
                try:
                    namespace["main"]()
                except BaseException:
                    traceback.print_exc()
                    raise
    finally:
        sys.argv = saved_argv
    charge(ctx)
    report_raw, report_row = read_whole(root/"report.json")
    restored = json_data(report_raw)
    need(restored["status"] == "PASS" and restored["selected_restored_file_count"] == 44 and
         restored["all_262_tar_members_byte_bound"] is True and restored["all_698_logical_identities_byte_bound"] is True,
         "original restoration all-member receipt")
    for value in restored["scope"].values():
        need(type(value) is int and value == 0, "data-only original restoration")
    rows = tree_rows(root, full=True)
    relative_rows = {Path(path).relative_to(root).as_posix():row for path,row in rows.items()}
    need(len(rows) == 49 and set(relative_rows)-{"report.json"} == set(restored["artifacts"]), "complete49 restored physical files")
    for name, fixed in restored["artifacts"].items():
        row = relative_rows[name]
        need(exact_id(row) == exact_id(fixed) and row["mode"] == fixed["mode"] == 0o600, "all restored file bytes and mode")
    qualification_raw, qualification_row = read_whole(root/"original-views-report.json")
    need(qualification_row["git_blob"] == "d14416ff0c043df0a1601db5f5aefe31740ab074", "original complete qualification report")
    qualification = json_data(qualification_raw)
    need(qualification["status"] == "PASS" and qualification["compiler_profile"] == "hepta.hia.program.link-views.v1" and
         type(qualification["identical_empty_PATH_compiles"]) is int and qualification["identical_empty_PATH_compiles"] == 2 and
         qualification["complete_compiler_inventory_rechecked"] is True, "original qualification assertions")
    ordinary = {name[9:]:row for name,row in relative_rows.items() if name.startswith("ordinary/")}
    need(len(ordinary) == 43 and set(ordinary) == set(qualification["compiler_inputs"]) == set(qualification["compiler_snapshots"]), "complete43 qualification inputs")
    for name, row in ordinary.items():
        need(exact_id(row) == exact_id(qualification["compiler_inputs"][name]) == exact_id(qualification["compiler_snapshots"][name]),
             "whole original qualification member")
    for name in ("compiler","compiler-rebuilt-1","compiler-rebuilt-2","compiler-seed"):
        need(exact_id(ordinary[name]) == COMPILER, "four original compiler bytes")
    ctx["restored_initial"] = rows
    ctx["restoration"] = {"report":report_row,"qualification":qualification_row,"all49":rows,
                          "new_host_data_copies_only":True,"old_scene_continuity_claim":False}
    return read_whole(root/"ordinary/compiler")[0]



def run_component(ctx, repo):
    compiler_raw = restore_original(ctx, repo)
    need(identity(compiler_raw) == COMPILER, "exact original compiler")
    copied = {}
    for role, name in (("runner","runner.py"),("owner","owner.py"),("frame","frame.py"),("restorer","restorer.py")):
        copied[role] = put(ctx, "inputs/"+name, ctx["raw_inputs"][role])
    copied["request"] = put(ctx, "inputs/request.json", read_whole(repo/REQUEST_PATH)[0])
    choice = ctx["choice"]
    source = ctx["raw_inputs"][choice["source"]]
    copied["source"] = put(ctx, "inputs/source.hepta", source)
    copied["fixture"] = put(ctx, "inputs/fixture.c", ctx["raw_inputs"][choice["fixture"]])
    copied["expected_stdout"] = put(ctx, "inputs/expected.stdout", ctx["expected_stdout"])
    copied["expected_metadata"] = put(ctx, "inputs/expected-metadata.hex", ctx["raw_inputs"][choice["expected_metadata"]])
    for row in choice["headers"]:
        copied[row["role"]] = put(ctx, "inputs/"+row["name"], ctx["raw_inputs"][row["role"]])
    compiler_row = put(ctx, "tools/compiler", compiler_raw, mode=0o500)
    ctx["copied_inputs"] = copied
    ctx["output"].joinpath("tmp").mkdir(mode=0o700)
    first, _ = invoke(ctx, "compile-1", "compiler", [compiler_row["path"]], 120, source)
    second, _ = invoke(ctx, "compile-2", "compiler", [compiler_row["path"]], 120, source)
    need(first == second, "two complete compiler outputs match")
    canonical = canonical_object(first, choice["metadata"], choice["profile"])
    need(canonical["metadata"] == identity(ctx["expected_metadata"]), "complete predicted canonical metadata")
    ctx["canonical"] = canonical
    ctx["object"] = put(ctx, "subject.o", first)
    put_json(ctx, "canonical-object.json", {"schema":"heptakernel.hia-hash-components-canonical.v1",
       "status":"DOUBLE_COMPILE_COMPLETE_CANONICAL_PASS","object":ctx["object"],
       "compiler":compiler_row,"source":identity(source),"canonical":canonical,"compiler_calls":2})
    gcc = [ctx["tools"]["gcc"]["path"], "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
           "-fno-builtin", "-fno-pie", "-no-pie", "-Wl,-z,noexecstack",
           str(ctx["output"]/"inputs/fixture.c"), str(ctx["output"]/"subject.o"),
           "-o", str(ctx["output"]/"native")]
    invoke(ctx, "gcc", "GCC", gcc, 60)
    native_path = ctx["output"]/"native"
    native_raw, _ = read_whole(native_path)
    need(len(native_raw) <= MAX_STREAM, "native image bound")
    native_path.chmod(0o500)
    native_raw, native_row = read_whole(native_path)
    linked = verify_linked(first, native_raw, canonical, ctx["expected_metadata"], choice["metadata"])
    ctx["linked"], ctx["native"] = linked, native_row
    put_json(ctx, "linked-bytes.json", linked)
    stdout, command = invoke(ctx, "native", "native", [str(native_path)], 60)
    need(stdout == ctx["expected_stdout"], "complete native stdout differs from fixed expectation")
    summary = json_data(stdout.splitlines()[-1])
    need(json.dumps(summary,sort_keys=True,separators=(",",":")) ==
         json.dumps(choice["expected_summary"],sort_keys=True,separators=(",",":")), "independently bound native summary")
    need(read_whole(native_path)[0] == native_raw and read_whole(ctx["output"]/"subject.o")[0] == first and
         read_whole(Path(compiler_row["path"]))[0] == compiler_raw, "compiler/object/native bytes unchanged")
    ctx["native_summary"], ctx["native_stdout"], ctx["full_expected_stdout_equal"] = summary, command["stdout"], True
    need(ctx["counts"] == {"compiler":2,"GCC":1,"native":1} and ctx["attempts"] == ctx["counts"], "exactly four unique subject commands")

def postcheck(ctx):
    current = {}
    for path, expected in ctx["charged_inputs"].items():
        raw, row = read_whole(Path(path))
        need(row == expected, "whole selected input/tool unchanged: "+path)
        current[path] = row
    need(tree_rows(ctx["output"]/"restored", full=True) == ctx["restored_initial"], "complete restored49 unchanged")
    for row in ctx["copied_inputs"].values():
        need(read_whole(Path(row["path"]))[1] == row, "copied source/reference unchanged")
    return {"all_selected_inputs_and_six_tools_unchanged":True,"complete_restored49_unchanged":True,
            "copied_inputs_unchanged":True,"current":current,"old_VM_or_SDK_continuity_claim":False}



def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--component", required=True, choices=("integer","byte"))
    parser.add_argument("--repo", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode and
         not sys.flags.optimize and __debug__, "use Python -I -S -B without optimization")
    need(sys.platform.startswith("linux") and sys.byteorder == "little" and os.uname().machine == "x86_64", "Linux x86-64 host")
    need(os.environ.get("GITHUB_RUN_ATTEMPT") == "1", "only the first CI run attempt")
    need(os.environ.get("GITHUB_REPOSITORY") == "TrillionniumFoundation/HeptaKernel" and
         os.environ.get("GITHUB_REF") == "refs/heads/codex/hia-shared-vm-8180" and
         os.environ.get("GITHUB_EVENT_NAME") == "push" and
         os.environ.get("GITHUB_JOB") == "finite-component" and
         os.environ.get("GITHUB_WORKFLOW_SHA") == os.environ.get("GITHUB_SHA") and
         os.environ.get("GITHUB_WORKFLOW_REF") ==
         "TrillionniumFoundation/HeptaKernel/.github/workflows/hia-hash-libexec-once.yml@refs/heads/codex/hia-shared-vm-8180",
         "exact new workflow context")
    repo, output = args.repo.absolute(), args.output.absolute()
    need(repo.is_dir() and repo.resolve(strict=True) == repo and not repo.is_symlink(), "canonical repository")
    need(not output.exists() and not output.is_symlink() and output.parent.resolve(strict=True) == output.parent, "fresh canonical output")
    need(repo != output and repo not in output.parents and output not in repo.parents, "disjoint repository and output")
    os.umask(0o077)
    started = time.monotonic()
    ctx = {"output":output,"charged_inputs":{},"outer_deadline":started+480,
           "work_deadline":started+465,"commands":[],"counts":{"compiler":0,"GCC":0,"native":0},
           "attempts":{"compiler":0,"GCC":0,"native":0},"ownership":None,"peak_with_reserve":0}
    output.mkdir(mode=0o700)
    for signum in (signal.SIGTERM,signal.SIGINT,signal.SIGALRM):
        signal.signal(signum, wrapper_stop_signal)
    signal.alarm(480)
    succeeded, error, trace = False, None, None
    report_row = None
    try:
        admit(ctx, repo, args.component)
        ctx["ownership"] = begin_child_ownership()
        put_json(ctx, "ownership-start.json", ctx["ownership"])
        run_component(ctx, repo)
        ctx["postcheck"] = postcheck(ctx)
        succeeded = True
    except BaseException as exc:
        error = {"type":type(exc).__name__,"message":str(exc)[:2000]}
        trace = traceback.format_exc().encode("utf-8")
    finally:
        if ctx["ownership"] is not None:
            left = ctx["outer_deadline"] - time.monotonic()
            closure = close_owned_descendants(ctx["ownership"], min(10.0,max(0.001,left)))
        else:
            closure = {"closed":sum(ctx["attempts"].values()) == 0,
                       "status":"NO_SUBJECT_ATTEMPTED" if sum(ctx["attempts"].values()) == 0 else "CLOSURE_UNKNOWN",
                       "signals":[],"reaped":[]}
        if not closure["closed"] or closure["signals"] or closure["reaped"] or time.monotonic() >= ctx["outer_deadline"]:
            succeeded = False
            if error is None:
                error = {"type":"FinalClosureOrDeadline","message":"Final ownership or outer deadline did not close normally."}
        try:
            if trace is not None:
                put(ctx, "runner-failure.txt", trace, working=False)
            inventory = tree_rows(output, full=closure["closed"])
            report = {"schema":"heptakernel.hia-hash-components-ci-result.v1",
                "status":"PASS" if succeeded else "FAIL","component":args.component,
                "campaign":CAMPAIGN,"prior_tool_resolution_failure":ctx.get("prior_tool_resolution_failure"),
                "tool_resolution":ctx.get("tool_resolution"),
                "request":ctx.get("request_row"),"selected_inputs":ctx.get("selected"),
                "new_host_tools":ctx.get("tools"),"restoration":ctx.get("restoration"),
                "subject_attempts":ctx["attempts"],"subject_launches":ctx["counts"],
                "commands":ctx["commands"],"canonical":ctx.get("canonical"),
                "object":ctx.get("object"),"native":ctx.get("native"),"linked":ctx.get("linked"),
                "full_expected_stdout_equal":ctx.get("full_expected_stdout_equal",False),
                "native_stdout":ctx.get("native_stdout"),"native_summary":ctx.get("native_summary"),
                "postcheck":ctx.get("postcheck"),"final_ownership_closure":closure,
                "output_inventory_before_report":inventory,"inventory_full_hashes":closure["closed"],
                "budget_before_report":charge(ctx,working=False),
                "peak_admitted_bytes_with_reserve":ctx["peak_with_reserve"],
                "elapsed_seconds":round(time.monotonic()-started,6),
                "limits":LIMITS,"work_deadline_reserves_seconds":15,
                "error":error,"new_historical_qualification_runs":0,
                "new_guest_runs":0,"new_Analyzer_runs":0,"new_objdump_runs":0,
                "complete_runner_SDK_claim":False,"old_host_identity_or_scene_continuity_claim":False,
                "process_scope":"Four explicit subject commands maximum; GCC may run its normal observed toolchain children. Original subreaper/pidfd helper owns cleanup.",
                "github":{key:os.environ.get(key) for key in ("GITHUB_REPOSITORY","GITHUB_REF","GITHUB_EVENT_NAME","GITHUB_RUN_ID","GITHUB_RUN_ATTEMPT","GITHUB_SHA","GITHUB_JOB","GITHUB_WORKFLOW_REF","GITHUB_WORKFLOW_SHA")}}
            report_raw = (json.dumps(report,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
            if len(report_raw) > MAX_STREAM:
                succeeded = False
                overflow = put(ctx, "report-overflow.json", report_raw, working=False)
                report = {"schema":"heptakernel.hia-hash-components-ci-result.v1","status":"FAIL",
                    "component":args.component,"error":{"type":"ReportSizeLimit",
                    "message":"The complete report exceeded8MiB; its full untruncated bytes are retained in the artifact."},
                    "full_report":overflow,"subject_attempts":ctx["attempts"],"subject_launches":ctx["counts"],
                    "final_ownership_closure":closure}
                report_raw = (json.dumps(report,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
            need(len(report_raw) <= MAX_STREAM, "final report at most8MiB")
            report_row = put(ctx, "report.json", report_raw, working=False)
            need(read_whole(Path(report_row["path"]))[0] == report_raw, "complete final report readback")
        except BaseException as final_error:
            succeeded = False
            # Admission/storage failure may prevent every further file write.
            # Preserve the first failure and ownership outcome in bounded CI logs.
            diagnostic = {"status":"FAIL","phase":"finalization",
                "error_type":type(final_error).__name__,"message":str(final_error)[:2000],
                "report":report_row,"original_error":error,
                "original_trace_identity":identity(trace) if trace is not None else None,
                "original_trace_utf8":trace.decode("utf-8") if trace is not None and len(trace) <= MAX_STREAM // 4 else None,
                "original_trace_complete_in_diagnostic":trace is None or len(trace) <= MAX_STREAM // 4,
                "subject_attempts":ctx["attempts"],"subject_launches":ctx["counts"],
                "final_ownership_closure":closure,
                "report_gap":"Final report storage failed; this log is failure evidence, never component qualification."}
            diagnostic_text = json.dumps(diagnostic,sort_keys=True,allow_nan=False)
            if len(diagnostic_text.encode("utf-8")) > MAX_STREAM:
                diagnostic["original_trace_utf8"] = None
                diagnostic["original_trace_complete_in_diagnostic"] = trace is None
                diagnostic["report_gap"] += " The full trace exceeds the bounded log diagnostic; its identity is retained."
                diagnostic_text = json.dumps(diagnostic,sort_keys=True,allow_nan=False)
            need(len(diagnostic_text.encode("utf-8")) <= MAX_STREAM, "bounded finalization diagnostic")
            print(diagnostic_text, file=sys.stderr)
        finally:
            signal.alarm(0)
    print(json.dumps({"status":"PASS" if succeeded else "FAIL","component":args.component,
                      "report":report_row,"subject_attempts":ctx["attempts"],"subject_launches":ctx["counts"]},sort_keys=True))
    return 0 if succeeded and report_row is not None else 1

if __name__ == "__main__":
    raise SystemExit(main())
