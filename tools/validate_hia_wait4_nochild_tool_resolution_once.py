#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""New once-only wait4 campaign after a proved zero-subject GCC-path preflight failure."""
from pathlib import Path, PurePosixPath
import argparse, ast, contextlib, ctypes, hashlib, json, os, re, resource
import signal, stat, struct, subprocess, sys, time, traceback, types
import io, lzma, tarfile
REQUEST_PATH = "validation/hia-wait4-nochild-tool-resolution-ci-8180/request.json"
CAMPAIGN = "hia-wait4-nochild-8180-tool-resolution-01"
SCENE_NAME = "heptakernel-hia-wait4-nochild-tool-resolution-ci-8180-01"
WORKFLOW_PATH = ".github/workflows/hia-wait4-nochild-tool-resolution-once.yml"
WORKFLOW_JOB = "finite-tool-resolution"
FROZEN_PARENT_PATH = "validation/hia-wait4-nochild-tool-resolution-ci-8180/frozen-original-parent-runner.py.txt"
PRIOR_INPUTS = json.loads("{\"prior_runner\":{\"path\":\"tools/validate_hia_wait4_nochild_once.py\",\"mode\":420,\"bytes\":86961,\"sha256\":\"e78ab1a09994edb0b9d9ace9d5b8fe90e1d5f91b091216366c559400709c630e\",\"git_blob\":\"1e591c681e139c11ce946e1ec85eb427c6506bc9\"},\"prior_request\":{\"path\":\"validation/hia-wait4-nochild-ci-8180/request.json\",\"mode\":420,\"bytes\":10306,\"sha256\":\"229023a9d9af1e85ad9a2b4b090e6cf474fd811d26d98f6ec96fb48f21e929f7\",\"git_blob\":\"f009bfa6f63eae127560b421db616fda56733278\"},\"prior_workflow\":{\"path\":\".github/workflows/hia-wait4-nochild-once.yml\",\"mode\":420,\"bytes\":6323,\"sha256\":\"4bb7ae7a986b535010f87159fbf2aeedea2c5f4dfbaeb2aff43c73ec81f68b04\",\"git_blob\":\"8464ad431a724c59d1b7ddf0ed0b119ebfce94d7\"},\"prior_report\":{\"path\":\"validation/hia-wait4-nochild-ci-8180/original-preflight-failure/report.json\",\"mode\":420,\"bytes\":3205,\"sha256\":\"bd62346752058418750cf350f1173a4acfece038412af95e4dbdcc91866b2282\",\"git_blob\":\"f6630dda4737c56b408bdcfbc7a206f72a0b4a4b\"},\"prior_run\":{\"path\":\"validation/hia-wait4-nochild-ci-8180/original-preflight-failure/original-run.json\",\"mode\":420,\"bytes\":14065,\"sha256\":\"563f0df98843f83489950a61404d5f9c2742296aabb7f11141a6a1d6ef78dc9f\",\"git_blob\":\"38cf8480d3aebf61fdf7c2de769f06e8c2bfc37e\"},\"prior_jobs\":{\"path\":\"validation/hia-wait4-nochild-ci-8180/original-preflight-failure/original-jobs.json\",\"mode\":420,\"bytes\":2699,\"sha256\":\"8c35acb067e61366333313bcd74a49d124fd9c81fdf70498ee9ea97e5a2468ea\",\"git_blob\":\"abd315e6d942d397a6e1863c3030dc9d2d146a87\"},\"prior_log\":{\"path\":\"validation/hia-wait4-nochild-ci-8180/original-preflight-failure/full-job.log\",\"mode\":420,\"bytes\":33226,\"sha256\":\"bd90e8248cfad8dc1ec7d6b1b8d449be441fed07245946025e8de8517498c866\",\"git_blob\":\"5d7c6e5c693c6281c5bb7cab0d0e7901f4020d3b\"},\"prior_observation\":{\"path\":\"validation/hia-wait4-nochild-ci-8180/original-preflight-failure/observation.json\",\"mode\":420,\"bytes\":3330,\"sha256\":\"3dd9884af0d4e3620ba2411b08e42436a4092527eb8c7933627c9b34dcc195dd\",\"git_blob\":\"02792c8a55b071de5920f07142747b42acda7e17\"}}")
PRIOR_FAILURE_POLICY = json.loads("{\"original\":{\"run_id\":50417046306,\"job_id\":155557621401,\"head_sha\":\"d6040c3b120ec63726b37013d61cde9e4aae1964\",\"run_attempt\":1,\"run_status\":\"completed\",\"run_conclusion\":\"failure\",\"job_status\":\"completed\",\"job_conclusion\":\"failure\"},\"evidence_roles\":[\"prior_runner\",\"prior_request\",\"prior_workflow\",\"prior_report\",\"prior_run\",\"prior_jobs\",\"prior_log\",\"prior_observation\"],\"complete_report_role\":\"prior_report\",\"complete_run_role\":\"prior_run\",\"complete_jobs_role\":\"prior_jobs\",\"complete_job_log_role\":\"prior_log\",\"observation_role\":\"prior_observation\",\"original_request_role\":\"prior_request\",\"original_runner_role\":\"prior_runner\",\"original_workflow_role\":\"prior_workflow\",\"required_subject_attempts\":{\"compiler\":0,\"GCC\":0,\"native\":0},\"required_subject_launches\":{\"compiler\":0,\"GCC\":0,\"native\":0},\"required_ownership_status\":\"NO_SUBJECT_ATTEMPTED\",\"original_run_rerun\":false,\"new_campaign_after_observed_zero_subjects\":true}")
MAX_TOTAL = 128 * 1024 * 1024
MAX_FILE = 64 * 1024 * 1024
OUTPUT_RESERVE = 32 * 1024 * 1024
MAX_STREAM = 8 * 1024 * 1024
ELF_HEADER = struct.Struct("<16sHHIQQQIHHHHHH")
SECTION = struct.Struct("<IIQQQQIIQQ")
SYMBOL = struct.Struct("<IBBHQQ")
FIXED_HELPERS = {"owner":"3a33f41f815cafc1950df46d5d1755093145ecba","frame":"9db079c9cea596c818119c425f3d9ce5ee15a585","parent_runner":"d1a81a0cb9539c6dfc45c4557aaeef0febd5e354"}
COMPILER = {"bytes":853923,"sha256":"f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"}
LIMITS = json.loads("{\"outer_seconds\":480,\"compiler_seconds\":120,\"GCC_seconds\":60,\"native_seconds\":60,\"cpu_seconds\":120,\"address_space_bytes\":2147483648,\"file_size_bytes\":8388608,\"core_bytes\":0,\"maximum_total_bytes\":134217728,\"maximum_member_bytes\":67108864,\"output_reserve_bytes\":33554432}")
EXPECTED = json.loads("{\"wait4\":{\"source\":\"70007fdab798d2822579e9cf9b496fd9869577bd\",\"fixture\":\"7b79b154b8764ffdaad1bf0e29162d14ad3ff31c\",\"stdout\":\"92025c8f2a5025e6a6dd16fd3c1f5ffb6d998d1f\",\"stdout_bytes\":318,\"metadata\":\"de63874763bf5903d7aa114bd41f71773362313d\",\"headers\":{\"linux_wait4_nochild_reference.h\":\"68e00cfc84c188aee16325e9b513afddb4ce7929\"},\"metadata_shape\":{\"source_export_order\":[\"native_vfs_resident_bridge\",\"native_vfs_frame_bridge\"],\"source_import_order\":[\"native_vfs_open_packet\",\"native_vfs_user_stage_in\",\"native_linux_vfs_dispatch\",\"native_vfs_user_stage_out\"],\"exports\":{\"native_vfs_resident_bridge\":{\"parameters\":[6,7,7],\"result\":1,\"effects\":14,\"call_sites\":0,\"contract\":1},\"native_vfs_frame_bridge\":{\"parameters\":[7,7,7],\"result\":3,\"effects\":14,\"call_sites\":0,\"contract\":1}},\"imports\":{\"native_vfs_open_packet\":{\"parameters\":[6,6,7],\"result\":3,\"effects\":14,\"call_sites\":2,\"contract\":1},\"native_vfs_user_stage_in\":{\"parameters\":[6,7],\"result\":3,\"effects\":14,\"call_sites\":1,\"contract\":1},\"native_linux_vfs_dispatch\":{\"parameters\":[7,7,7],\"result\":1,\"effects\":14,\"call_sites\":2,\"contract\":1},\"native_vfs_user_stage_out\":{\"parameters\":[6,7],\"result\":3,\"effects\":14,\"call_sites\":1,\"contract\":1}}},\"profile\":{\"section\":\".hia.abi\",\"magic\":\"HIALVW01\",\"records\":6,\"external_calls\":6,\"contract\":1},\"summary\":{\"status\":\"PASS\",\"entries\":6056,\"wait\":6000,\"identity\":28,\"shape\":6,\"stopped\":12,\"frame\":10,\"reference\":6000,\"full_rax\":6056,\"root_checks\":18168,\"root_bytes\":109413752,\"external_calls\":0,\"echild\":107,\"einval\":3256,\"esrch\":264,\"scope_enosys\":2373,\"empty_wait_model\":2480,\"copyouts\":0,\"rng\":\"f30e6e4d07fa262f\",\"fingerprint\":\"2765538c4cecdad3\"}}}")
ARCHIVE_INPUTS = json.loads("{\"archive\":{\"bytes\":664816,\"sha256\":\"8c6012cc8a344f1ee210260c380ae425cdd67fbedbb14ed6f8bb00b5674be691\",\"git_blob\":\"5c51fcf459d9c5757ca196d08f491a9be19d2e1f\"},\"archive_manifest\":{\"bytes\":142363,\"sha256\":\"3bc60fef00a7abcf85a767c7c9a855dc01c8cd66c775de1f14879bff4fcc0071\",\"git_blob\":\"53774d08dc4a5a5d37f29784709fcdcfaaaab4a6\"},\"bootstrap_report\":{\"bytes\":139981,\"sha256\":\"3d66e84b76d45cbdf70ff2489287c35ba1b596753185b7dc24edb3696bd58160\",\"git_blob\":\"a2f6cf1c657a52c62ec553b2dfbfa8b4165e22ee\"},\"qualification_report\":{\"bytes\":282185,\"sha256\":\"e1fd8f93384acb6563e3e79853609d42180dca868b3c0c5c9a0154ec612c8637\",\"git_blob\":\"18e6f6941518f7d65fa1338e0a377804b5f92a8a\"},\"custody_report\":{\"bytes\":12130,\"sha256\":\"7e8d1eaa07f49f0e45d5f617759114f73b818d2a3bfc765c3fe57dabfe6cc98a\",\"git_blob\":\"436615283ce9a79917622e7abfe8ec63128a9f07\"},\"candidate_abi\":{\"bytes\":10740,\"sha256\":\"a037980f6f4fee504241f49be386d4725084690eef10f042ef36531f686a7e44\",\"git_blob\":\"19718e8d4fc6aef2f3cf78ba2cd403f33f6ff832\"},\"compiler_lock\":{\"bytes\":4436,\"sha256\":\"c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04\",\"git_blob\":\"a4b8a2a59ba99c11187cd93c8b0ca402088cd28f\"}}")
RECOVERY_POLICY = json.loads("{\"archive_files\":731,\"archive_regular_bytes\":54950668,\"selected_files\":42,\"selected_bytes\":9063145,\"selection\":\"bootstrap/\",\"copied_mode\":384,\"original_modes_verified_and_recorded\":true,\"execution_compiler_member\":\"bootstrap/compiler-rebuilt-2\",\"execution_compiler_bytes\":853923,\"execution_compiler_sha256\":\"f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07\",\"new_execution_copy_mode\":320,\"no_bootstrap_or_qualification_execution\":true}")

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



def parse_fixture_stdout(raw):
    need(type(raw) is bytes and len(raw) == 318 and raw.endswith(b"\n"), "exact finite fixture stdout size")
    lines = raw.decode("ascii").splitlines()
    need(len(lines) == 5 and lines[0] == "PASS wait4 nochild bridge candidate", "fixed fixture heading and lines")
    groups = [
        ("entries", "wait", "identity", "shape", "stopped", "frame"),
        ("reference", "full_rax", "root_checks", "root_bytes", "external_calls"),
        ("echild", "einval", "esrch", "scope_enosys", "empty_wait_model", "copyouts"),
        ("rng", "fingerprint"),
    ]
    result = {"status": "PASS"}
    for line, names in zip(lines[1:], groups):
        words = line.split(" ")
        need(len(words) == len(names), "fixture field count")
        for word, name in zip(words, names):
            pair = word.split("=")
            need(len(pair) == 2 and pair[0] == name, "fixed ordered fixture field")
            value = pair[1]
            if name in ("rng", "fingerprint"):
                need(re.fullmatch(r"[0-9a-f]{16}", value) is not None, "complete fixed-width fixture fingerprint")
                result[name] = value
            else:
                need(re.fullmatch(r"0|[1-9][0-9]*", value) is not None, "canonical nonnegative fixture count")
                result[name] = int(value)
    return result


def object_relocations(raw, metadata, config):
    obj = elf_view(raw, 1)
    text, reloc, table = (obj["sections"][name] for name in (".text", ".rela.text", ".symtab"))
    need(reloc["type"] == 4 and reloc["stride"] == 24 and reloc["bytes"] == 144 and
         reloc["link"] == table["index"] and config["external_calls"] == 6, "complete six canonical PLT32 records")
    need(not any(row["bytes"] and row["type"] in (4, 9, 19) and row["index"] != reloc["index"]
                 for row in obj["rows"]), "no unexamined object relocation sections")
    order = metadata["source_export_order"] + metadata["source_import_order"]
    expected_indices = {name: index + 2 for index, name in enumerate(order)}
    imports = metadata["source_import_order"]
    tally = {name: 0 for name in imports}
    records = []
    for index in range(6):
        position = reloc["offset"] + index * 24
        offset, info, addend = struct.unpack_from("<QQq", raw, position)
        symbol_index, relocation_type = info >> 32, info & 0xffffffff
        need(relocation_type == 4 and addend == -4 and symbol_index >= 2 and
             symbol_index - 2 < len(order), "exact PLT32 symbol/type/addend")
        name = order[symbol_index - 2]
        need(name in imports and expected_indices[name] == symbol_index, "PLT32 targets a declared typed import")
        symbol = SYMBOL.unpack_from(raw, table["offset"] + symbol_index * 24)
        need(symbol[1:] == (18, 0, 0, 0, 0), "undefined canonical function import")
        need(1 <= offset and offset + 4 <= text["bytes"] and
             raw[text["offset"] + offset - 1] == 0xe8 and
             raw[text["offset"] + offset:text["offset"] + offset + 4] == b"\0" * 4,
             "E8 call and complete zero four-byte operand")
        records.append({"record_index": index, "offset": offset, "symbol_index": symbol_index,
                        "symbol": name, "type": relocation_type, "addend": addend, "width": 4})
        tally[name] += 1
    intervals = sorted((row["offset"], row["offset"] + 4) for row in records)
    need(all(a[1] <= b[0] for a, b in zip(intervals, intervals[1:])), "all six relocation slots are disjoint")
    need(tally == {name: metadata["imports"][name]["call_sites"] for name in imports} and
         list(tally.values()) == [2, 1, 2, 1], "complete per-import consumer call tally")
    return {"status": "ALL_SIX_CANONICAL_PLT32_RECORDS_PASS", "count": 6, "patch_bytes": 24,
            "records": records, "import_tally": tally,
            "complete_relocation_bytes": identity(raw[reloc["offset"]:reloc["offset"] + reloc["bytes"]])}


def program_headers(native):
    offset, count, stride = native["u64"](32), native["u16"](56), native["u16"](54)
    need(stride == 56 and 0 < count <= 128, "complete native program header dimensions")
    native["bounds"](offset, count * stride)
    rows = []
    for index in range(count):
        at = offset + index * stride
        row = {"index": index, "type": native["u32"](at), "flags": native["u32"](at + 4),
               "offset": native["u64"](at + 8), "address": native["u64"](at + 16),
               "file_bytes": native["u64"](at + 32), "memory_bytes": native["u64"](at + 40)}
        native["bounds"](row["offset"], row["file_bytes"])
        need(row["address"] + row["memory_bytes"] <= (1 << 53) - 1 and
             row["file_bytes"] <= row["memory_bytes"], "complete safe program segment extent")
        rows.append(row)
    stacks = [row for row in rows if row["type"] == 0x6474e551]
    need(len(stacks) == 1 and stacks[0]["flags"] & 1 == 0, "nonexecutable GNU stack")
    loads = sorted((row for row in rows if row["type"] == 1), key=lambda row: row["address"])
    need(loads and all(a["address"] + a["memory_bytes"] <= b["address"] for a, b in zip(loads, loads[1:])),
         "all native LOAD memory ranges are disjoint")
    return rows


def verify_runtime_relocations(native, segments, hia_address, hia_bytes, metadata_section):
    raw, rows = native["raw"], native["rows"]
    loads = [row for row in segments if row["type"] == 1]
    hia_file_start = native["sections"][".text"]["offset"] + hia_address - native["sections"][".text"]["address"]
    dynamic_segments = [row for row in segments if row["type"] == 2]
    dynamic_sections = [row for row in rows if row["type"] == 6]
    need(len(dynamic_segments) == len(dynamic_sections) == 1, "one complete PT_DYNAMIC and SHT_DYNAMIC")
    dynamic, section = dynamic_segments[0], dynamic_sections[0]
    need(section["flags"] & 2 and section["stride"] == 16 and section["bytes"] % 16 == 0 and
         (dynamic["offset"], dynamic["address"], dynamic["file_bytes"]) ==
         (section["offset"], section["address"], section["bytes"]) and
         dynamic["file_bytes"] == dynamic["memory_bytes"] and 0 < section["bytes"] <= 65536,
         "loader dynamic table is the complete inspected section")
    need(any(load["address"] <= dynamic["address"] and
             dynamic["address"] + dynamic["file_bytes"] <= load["address"] + load["file_bytes"] and
             load["offset"] + dynamic["address"] - load["address"] == dynamic["offset"]
             for load in loads), "dynamic table complete file-backed LOAD mapping")
    # This is the fixed GNU standalone scope, not a general ELF loader.
    # All unrecognized tags fail closed, including RELR and Android packed forms.
    known_tags = set(range(0, 31)) | {32, 33, 34, 0x6ffffef5, 0x6ffffff0,
        0x6ffffff9, 0x6ffffffa, 0x6ffffffb, 0x6ffffffc, 0x6ffffffd, 0x6ffffffe, 0x6fffffff}
    tags, ordered, terminated = {}, [], False
    for index in range(section["bytes"] // 16):
        at = section["offset"] + index * 16
        tag, value = native["u64"](at), native["u64"](at + 8)
        if terminated:
            need(tag == value == 0, "zero dynamic table tail")
            continue
        need(tag in known_tags, "unsupported dynamic tag or packed relocation encoding")
        ordered.append({"tag": tag, "value": value})
        if tag == 0:
            need(value == 0, "canonical DT_NULL")
            terminated = True
            continue
        need(tag not in tags or tag == 1, "unique dynamic scalar descriptor")
        if tag != 1:
            tags[tag] = value
    need(terminated, "complete terminated dynamic table")
    need(22 not in tags and tags.get(30, 0) & 4 == 0, "DT_TEXTREL and DF_TEXTREL unsupported")
    need(not any(row["type"] in (19, 0x60000001, 0x60000002) and row["bytes"] for row in rows),
         "packed SHT_RELR and Android relocation sections unsupported")
    relocation_sections = [row for row in rows if row["type"] in (4, 9) and row["bytes"]]
    need(all(row["flags"] & 2 for row in relocation_sections), "no unbound nonalloc native relocation sections")
    described = {}
    def bind(pointer_tag, size_tag, entry_tag, kind, label):
        descriptor_tags = (pointer_tag, size_tag) if entry_tag is None else (pointer_tag, size_tag, entry_tag)
        present = sum(tag in tags for tag in descriptor_tags)
        need(present == 0 or present == len(descriptor_tags), "complete relocation descriptor tag set")
        if not present:
            return None
        need(pointer_tag in tags and size_tag in tags and tags[size_tag] > 0, "complete nonempty loader relocation descriptor")
        stride = 24 if kind == 4 else 16
        if entry_tag is not None:
            need(tags.get(entry_tag) == stride, "loader relocation entry stride")
        matches = [row for row in relocation_sections if row["type"] == kind and
                   row["address"] == tags[pointer_tag] and row["bytes"] == tags[size_tag] and row["stride"] == stride]
        need(len(matches) == 1, "loader relocation descriptor equals one complete checked section")
        row = matches[0]
        need(row["index"] not in described and row["bytes"] % stride == 0, "distinct complete loader relocation tables")
        need(any(load["address"] <= row["address"] and
                 row["address"] + row["bytes"] <= load["address"] + load["file_bytes"] and
                 load["offset"] + row["address"] - load["address"] == row["offset"] for load in loads),
             "loader relocation table complete file mapping")
        described[row["index"]] = {"label": label, "section": row}
        return row
    rela = bind(7, 8, 9, 4, "DT_RELA")
    rel = bind(17, 18, 19, 9, "DT_REL")
    if any(tag in tags for tag in (23, 2, 20)):
        need(23 in tags and 2 in tags and tags.get(20) in (7, 17), "complete PLT loader relocation descriptor")
        bind(23, 2, None, 4 if tags[20] == 7 else 9, "DT_JMPREL")
    need(set(described) == {row["index"] for row in relocation_sections},
         "every allocated relocation section is bound to a loader descriptor")
    need(tags.get(11) == 24 and 6 in tags and 5 in tags and 10 in tags, "complete loader symbol and string descriptors")
    symbol_tables = [row for row in rows if row["type"] == 11 and row["bytes"]]
    need(len(symbol_tables) == 1, "one actual loader dynamic symbol table")
    symbol_table = symbol_tables[0]
    need(symbol_table["flags"] & 2 and symbol_table["address"] == tags[6] and symbol_table["stride"] == 24 and
         symbol_table["bytes"] % 24 == 0 and 1 <= symbol_table["bytes"] // 24 <= 65536 and
         symbol_table["link"] < len(rows), "complete dynamic symbol table geometry")
    strings = rows[symbol_table["link"]]
    need(strings["type"] == 3 and strings["flags"] & 2 and strings["address"] == tags[5] and
         strings["bytes"] == tags[10] and section["link"] == strings["index"],
         "loader strings and dynamic section link agree")
    for bound in (symbol_table, strings):
        need(any(load["address"] <= bound["address"] and bound["address"] + bound["bytes"] <=
                 load["address"] + load["file_bytes"] and load["offset"] + bound["address"] -
                 load["address"] == bound["offset"] for load in loads), "complete loader symbol/string file mapping")
    for index in range(symbol_table["bytes"] // 24):
        symbol_name_offset = native["u32"](symbol_table["offset"] + index * 24)
        need(symbol_name_offset < strings["bytes"], "every loader symbol name offset")
        name_start = strings["offset"] + symbol_name_offset
        name_end = raw.find(b"\0", name_start, strings["offset"] + strings["bytes"])
        need(name_end >= name_start and name_end - name_start <= 4096, "every complete bounded loader symbol name")
    writes, table_records = [], {}
    for relocation in relocation_sections:
        need(relocation["link"] == symbol_table["index"], "all runtime relocations use actual loader dynsym")
        stride = 24 if relocation["type"] == 4 else 16
        need(relocation["stride"] == stride and relocation["bytes"] % stride == 0,
             "complete native relocation row geometry")
        records = []
        for index in range(relocation["bytes"] // stride):
            need(len(writes) < 4096, "bounded runtime relocation inventory")
            at = relocation["offset"] + index * stride
            target, info = native["u64"](at), native["u64"](at + 8)
            kind, symbol_index = info & 0xffffffff, info >> 32
            need(symbol_index < symbol_table["bytes"] // 24, "runtime relocation symbol index")
            sp = symbol_table["offset"] + symbol_index * 24
            symbol = SYMBOL.unpack_from(raw, sp)
            need(symbol[0] < strings["bytes"], "runtime relocation symbol name offset")
            name_start = strings["offset"] + symbol[0]
            name_end = raw.find(b"\0", name_start, strings["offset"] + strings["bytes"])
            need(name_end >= name_start, "terminated runtime relocation symbol")
            symbol_name = raw[name_start:name_end].decode("ascii")
            if kind == 0:
                width = 0
            elif kind in (1, 6, 7, 8, 37):
                width = 8
            elif kind in (2, 4, 10, 11):
                width = 4
            elif kind == 5:
                width = symbol[5]
                need(symbol_index > 0 and 0 < width <= MAX_FILE, "COPY uses actual complete named nonempty dynsym st_size")
            else:
                raise ValueError("unsupported runtime relocation write width: " + str(kind))
            if kind in (8, 37):
                need(symbol_index == 0, "relative runtime relocation has no symbol")
            end = target + width
            need(end <= (1 << 53) - 1, "safe complete runtime write extent")
            mapped_files = []
            if width:
                need(any(load["flags"] & 2 and load["address"] <= target and
                         end <= load["address"] + load["memory_bytes"] for load in loads),
                     "runtime relocation write fits a complete writable LOAD")
                need(end <= hia_address or hia_address + hia_bytes <= target,
                     "whole runtime write interval excludes every HIA text byte")
                for load in loads:
                    left = max(target, load["address"])
                    right = min(end, load["address"] + load["file_bytes"])
                    if left < right:
                        file_start = load["offset"] + left - load["address"]
                        file_end = load["offset"] + right - load["address"]
                        need(file_end <= metadata_section["offset"] or
                             metadata_section["offset"] + metadata_section["bytes"] <= file_start,
                             "every file-backed runtime write mapping excludes complete HIA metadata")
                        need(file_end <= hia_file_start or hia_file_start + hia_bytes <= file_start,
                             "every file-backed runtime write mapping excludes complete HIA text")
                        mapped_files.append({"load_index": load["index"], "offset": file_start, "bytes": file_end - file_start})
            record = {"section": relocation["name"], "index": index, "type": kind,
                      "symbol_index": symbol_index, "symbol": symbol_name, "target": target,
                      "width": width, "end": end, "file_backed_mappings": mapped_files}
            if relocation["type"] == 4:
                record["addend"] = struct.unpack_from("<q", raw, at + 16)[0]
            writes.append(record)
            records.append(record)
        table_records[relocation["index"]] = records
    optimized_prefixes = []
    for count_tag, table, label in ((0x6ffffff9, rela, "DT_RELACOUNT"), (0x6ffffffa, rel, "DT_RELCOUNT")):
        if count_tag in tags:
            count = tags[count_tag]
            need(table is not None and count <= len(table_records[table["index"]]), "complete optimized relative prefix bound")
            prefix = table_records[table["index"]][:count]
            need(all(row["type"] == 8 and row["symbol_index"] == 0 and row["width"] == 8 for row in prefix),
                 "loader optimized relative prefix is exactly type8/symbol0/width8")
            optimized_prefixes.append({"tag": label, "count": count, "section": table["name"]})
    return {"all_loader_tables_bound": True, "all_runtime_write_extents_checked": True,
            "dynamic_table": identity(raw[section["offset"]:section["offset"] + section["bytes"]]),
            "dynamic_tags": ordered, "loader_relocation_sections": list(described.values()),
            "loader_dynsym": identity(raw[symbol_table["offset"]:symbol_table["offset"] + symbol_table["bytes"]]),
            "loader_dynstr": identity(raw[strings["offset"]:strings["offset"] + strings["bytes"]]),
            "optimized_relative_prefixes": optimized_prefixes, "write_extents": writes,
            "RELR_and_unknown_tags_or_widths_rejected": True,
            "metadata_protection_uses_file_backed_LOAD_mapping": True}


def verify_prior_zero_subject_failure(ctx, request, selected, raw):
    """Bind the complete completed original failure before this distinct campaign."""
    canonical = lambda value: json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
    need(canonical(request["prior_zero_subject_failure"]) == canonical(PRIOR_FAILURE_POLICY),
         "exact complete prior zero-subject failure prerequisite")
    for role, fixed in PRIOR_INPUTS.items():
        need(request["files"][role] == fixed and exact_id(selected[role]) == exact_id(fixed),
             "whole original failure/source provenance: " + role)
    original = json_data(raw["prior_request"])
    need(original["schema"] == "heptakernel.hia-wait4-nochild-ci-request.v1" and
         original["campaign"] == "hia-wait4-nochild-8180-ci-01", "exact original request scope")
    need(set(request) == set(original) | {"prior_zero_subject_failure"},
         "only the declared new campaign fields")
    for key in set(original) - {"schema", "campaign", "files", "host_tools"}:
        need(canonical(request[key]) == canonical(original[key]), "unchanged original request field: " + key)
    need(set(request["files"]) == set(original["files"]) | set(PRIOR_INPUTS),
         "unchanged original input roles plus complete provenance")
    for role, old_spec in original["files"].items():
        if role == "runner":
            need(old_spec == PRIOR_INPUTS["prior_runner"], "whole original runner identity")
        else:
            expected = {**old_spec, "path": FROZEN_PARENT_PATH} if role == "parent_runner" else old_spec
            need(request["files"][role] == expected, "unchanged subject/helper input: " + role)
    report = json_data(raw["prior_report"])
    prior_run = json_data(raw["prior_run"])
    prior_jobs = json_data(raw["prior_jobs"])
    observation = json_data(raw["prior_observation"])
    old = PRIOR_FAILURE_POLICY["original"]
    zero = {"compiler": 0, "GCC": 0, "native": 0}
    empty_closure = {"closed": True, "reaped": [], "signals": [], "status": "NO_SUBJECT_ATTEMPTED"}
    need(report["schema"] == "heptakernel.hia-wait4-nochild-ci-result.v1" and
         report["status"] == "FAIL" and report["component"] == "wait4", "complete failed original report")
    need(canonical(report["subject_attempts"]) == canonical(zero) and
         canonical(report["subject_launches"]) == canonical(zero) and report["commands"] == [],
         "zero original compiler/GCC/native attempts and launches")
    need(canonical(report["final_ownership_closure"]) == canonical(empty_closure),
         "original no-subject ownership closure")
    need(report["error"] == {"type": "FileNotFoundError",
         "message": "[Errno 2] No such file or directory: '/usr/lib/gcc/x86_64-linux-gnu/13/cc1'"},
         "original fixed GCC-13 preflight failure")
    need(all(report[key] is None for key in ("canonical", "linked", "native", "native_stdout",
         "native_summary", "object", "restoration", "restoration_progress")),
         "no original restoration/object/native result")
    need(report["github"] == {"GITHUB_JOB": "finite-candidate", "GITHUB_RUN_ATTEMPT": "1",
         "GITHUB_RUN_ID": str(old["run_id"]), "GITHUB_SHA": old["head_sha"]},
         "original report run/head/attempt/job provenance")
    need(prior_run["id"] == old["run_id"] and prior_run["head_sha"] == old["head_sha"] and
         prior_run["head_commit"]["id"] == old["head_sha"] and prior_run["run_attempt"] == 1 and
         prior_run["status"] == "completed" and prior_run["conclusion"] == "failure" and
         prior_run["event"] == "push" and prior_run["head_branch"] == "codex/hia-shared-vm-8180" and
         prior_run["path"] == PRIOR_INPUTS["prior_workflow"]["path"] and
         prior_run["repository"]["full_name"] == "TrillionniumFoundation/HeptaKernel",
         "complete original terminal server run provenance")
    need(prior_jobs["total_count"] == 1 and len(prior_jobs["jobs"]) == 1,
         "one original terminal job")
    old_job = prior_jobs["jobs"][0]
    need(old_job["id"] == old["job_id"] and old_job["run_id"] == old["run_id"] and
         old_job["run_attempt"] == 1 and old_job["head_sha"] == old["head_sha"] and
         old_job["head_branch"] == "codex/hia-shared-vm-8180" and old_job["name"] == "finite-candidate" and
         old_job["status"] == "completed" and old_job["conclusion"] == "failure",
         "complete original terminal server job provenance")
    need(observation["schema"] == "heptakernel.wait4-original-preflight-failure.v1" and
         observation["status"] == "ORIGINAL_FAILURE_RETAINED_ZERO_SUBJECTS" and
         canonical(observation["original"]) == canonical(old) and
         observation["complete_original_report"] == exact_id(selected["prior_report"]) and
         canonical(observation["subject_attempts"]) == canonical(zero) and
         canonical(observation["subject_launches"]) == canonical(zero) and
         observation["commands"] == [] and canonical(observation["ownership"]) == canonical(empty_closure),
         "whole retained observation agrees with original report and server provenance")
    need(observation["original_job_rerun"] is False and observation["original_job_cancelled"] is False and
         observation["restoration_performed"] is False and observation["candidate_object_observed"] is False and
         observation["native_fixture_observed"] is False and observation["runtime_qualified"] is False,
         "no prior execution or qualification substituted")
    need(request["campaign"] == CAMPAIGN and ctx["output"].name == SCENE_NAME,
         "new dedicated campaign and scene")
    need(os.environ.get("GITHUB_REPOSITORY") == "TrillionniumFoundation/HeptaKernel" and
         os.environ.get("GITHUB_REF") == "refs/heads/codex/hia-shared-vm-8180" and
         os.environ.get("GITHUB_EVENT_NAME") == "push" and os.environ.get("GITHUB_RUN_ATTEMPT") == "1" and
         os.environ.get("GITHUB_JOB") == WORKFLOW_JOB, "new first-attempt push job only")
    run_id = os.environ.get("GITHUB_RUN_ID", "")
    head = os.environ.get("GITHUB_SHA", "")
    need(re.fullmatch(r"[1-9][0-9]{0,19}", run_id) is not None and run_id != str(old["run_id"]) and
         re.fullmatch(r"[0-9a-f]{40}", head) is not None and head != old["head_sha"],
         "new run and head never reuse the original invocation identity")
    need(os.environ.get("GITHUB_WORKFLOW_REF") ==
         "TrillionniumFoundation/HeptaKernel/" + WORKFLOW_PATH + "@refs/heads/codex/hia-shared-vm-8180" and
         os.environ.get("GITHUB_WORKFLOW_SHA") == head, "new exact workflow source identity")
    proof = {"schema": "heptakernel.wait4-tool-resolution-prior-admission.v1",
             "status": "COMPLETE_PRIOR_ZERO_SUBJECT_FAILURE_VERIFIED", "original": old,
             "whole_provenance_inputs": {role: selected[role] for role in PRIOR_INPUTS},
             "subject_attempts": zero, "subject_launches": zero, "commands": [],
             "final_ownership_closure": empty_closure, "original_run_rerun": False,
             "new_campaign": CAMPAIGN, "prior_artifact_ZIP_independently_read": False,
             "prior_job_log_reparsed_by_this_runner": False,
             "source_fixture_reference_expected_metadata_and_owner_helpers_unchanged": True,
             "tool_discovery_subprocesses": 0, "new_campaign_qualification": False}
    ctx["prior_zero_subject_failure"] = proof
    put_json(ctx, "prior-zero-subject-failure.json", proof)
    for role in PRIOR_INPUTS:
        put(ctx, "prior/" + role + ".data", raw[role])
    return proof

def admit(ctx, repo, component):
    request_raw, request_row = read_whole(under(repo, REQUEST_PATH))
    env_id = {"bytes": int(os.environ["HEPTAKERNEL_REQUEST_BYTES"]),
              "sha256": os.environ["HEPTAKERNEL_REQUEST_SHA256"],
              "git_blob": os.environ["HEPTAKERNEL_REQUEST_GIT_BLOB"]}
    need(identity(request_raw) == exact_id(env_id), "whole externally pinned request")
    request = json_data(request_raw)
    need(request["schema"] == "heptakernel.hia-wait4-nochild-tool-resolution-ci-request.v1", "request schema")
    need("draft_status" not in request, "fully frozen request only")
    need(json.dumps(request["recovery_policy"], sort_keys=True, separators=(",", ":"), allow_nan=False) ==
         json.dumps(RECOVERY_POLICY, sort_keys=True, separators=(",", ":"), allow_nan=False), "fixed complete recovery policy")
    need(component == "wait4" and set(request["components"]) == {"wait4"}, "only the declared standalone wait4 candidate")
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
    roles = ["runner", "parent_runner", "owner", "frame", "archive", "archive_manifest",
             "bootstrap_report", "qualification_report", "custody_report", "compiler_lock", "candidate_abi"]
    roles += list(PRIOR_INPUTS)
    roles += [choice[key] for key in ("source", "fixture", "expected_stdout", "expected_metadata")]
    need(type(choice["headers"]) is list and len(choice["headers"]) == len(wanted["headers"]), "complete reference header count")
    names = set()
    for row in choice["headers"]:
        need(set(row) == {"role", "name"} and row["name"] in wanted["headers"] and row["name"] not in names, "fixed reference header")
        need(PurePosixPath(row["name"]).name == row["name"], "header basename")
        names.add(row["name"])
        roles.append(row["role"])
    need(len(roles) == len(set(roles)) and set(request["files"]) == set(roles), "exact distinct selected input roles")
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
    own_defs = functions_in(raw["runner"])
    for role, names in (("owner", ["owned_child_pids", "begin_child_ownership", "close_owned_descendants", "wrapper_stop_signal"]),
                        ("frame", ["need", "identity", "canonical_object"])):
        original_defs = functions_in(raw[role])
        for name in names:
            need(own_defs[name] == original_defs[name], "whole original function unchanged: " + name)
    for role, fixed in ARCHIVE_INPUTS.items():
        need(exact_id(selected[role]) == fixed, "whole frozen archive/provenance/source ABI input: " + role)
    manifest = json_data(raw["archive_manifest"])
    need(manifest["schema"] == "heptakernel.native-hia-static-disjoint-raw-manifest.v1" and
         manifest["archive"] == "native-hia-static-disjoint-raw.tar.xz" and
         manifest["file_count"] == 731 and manifest["total_raw_bytes"] == 54950668 and
         type(manifest["files"]) is dict and len(manifest["files"]) == 731, "fixed original archive manifest")
    lock = json_data(raw["compiler_lock"])
    need(lock["profile"] == "hepta.hia.program.disjoint.v1" and
         lock["compiler_bytes"] == COMPILER["bytes"] and lock["compiler_sha256"] == COMPILER["sha256"] and
         lock["metadata_contract"] == 1 and lock["metadata_section"] == ".hia.abi HIALVW01 version 1",
         "exact disjoint compiler profile and metadata contract")
    need(raw[choice["source"]].splitlines()[0] ==
         b"hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf", "unchanged disjoint candidate header")
    authored = json_data(raw["candidate_abi"])
    need(authored["source"]["git_blob"] == wanted["source"] and authored["status"] == "SOURCE_ONLY_UNPROMOTED_CANDIDATE"
         and authored["default_runtime_adopted"] is False and authored["expected_metadata"]["bytes"] == 1952
         and authored["expected_relocations"]["count"] == 6, "source-only candidate ABI and unresolved promotion gates")
    ctx.update(request=request, request_row=request_row, selected=selected, raw_inputs=raw)
    verify_prior_zero_subject_failure(ctx, request, selected, raw)
    tools = {}
    need(request["host_tools"] == {"gcc": "/usr/bin/gcc", "cc1": "{gcc_libexec}/cc1",
         "as": "/usr/bin/as", "collect2": "{gcc_libexec}/collect2", "ld": "/usr/bin/ld"},
         "exact filesystem-only GCC-major tool resolution policy")
    gcc_path = Path(request["host_tools"]["gcc"]).resolve(strict=True)
    gcc_match = re.fullmatch(r"(?:x86_64-linux-gnu-)?gcc-([1-9][0-9]{0,2})", gcc_path.name)
    need(gcc_match is not None, "resolved GCC filename contains a canonical major")
    major = gcc_match.group(1)
    libexec = Path("/usr/lib/gcc/x86_64-linux-gnu") / major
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
    stdout = raw[choice["expected_stdout"]]
    need(len(stdout) == wanted["stdout_bytes"] and stdout.endswith(b"\n"), "complete fixed expected stdout")
    need(canonical_json(parse_fixture_stdout(stdout)) == canonical_json(choice["expected_summary"]), "independent fixed expected summary binding")
    metadata_text = raw[choice["expected_metadata"]].decode("ascii")
    need(re.fullmatch(r"[0-9a-f]+\n", metadata_text) is not None, "canonical metadata hex")
    expected_metadata = bytes.fromhex(metadata_text.strip())
    need(len(expected_metadata) == 32 + 320 * choice["profile"]["records"], "whole metadata length")
    ctx.update(request=request, request_row=request_row, selected=selected, raw_inputs=raw,
               component=component, choice=choice, tools=tools, expected_stdout=stdout, expected_metadata=expected_metadata)
    put_json(ctx, "admission.json", {"schema":"heptakernel.hia-wait4-nochild-tool-resolution-ci-admission.v1",
       "campaign":CAMPAIGN, "prior_zero_subject_failure":ctx["prior_zero_subject_failure"],
       "tool_discovery_subprocesses":0,
       "status":"SELECTED_INPUTS_AND_NEW_HOST_OBSERVED", "component":component, "request":request_row,
       "inputs":selected, "tools":tools, "gcc_major_from_resolved_filename":major,
       "libexec_directory":str(libexec), "historical_helpers_unchanged":True,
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
               "link":u32(p+40), "info":u32(p+44), "align":u64(p+48), "stride":u64(p+56)}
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
         table["bytes"] % 24 == 0 and 1 <= table["bytes"] // 24 <= 65536 and table["link"] < count, "static complete symbol table")
    symbols = {}
    for index in range(table["bytes"] // 24):
        p = table["offset"] + index * 24
        name, info, section = string(rows[table["link"]], u32(p)), raw[p+4], u16(p+6)
        if name and info >> 4 == 1:
            need(name not in symbols, "unique defined global symbol")
            symbols[name] = {"name":name, "info":info, "other":raw[p+5], "section":section, "value":u64(p+8), "bytes":u64(p+16)}
    return {"raw":raw,"rows":rows,"sections":sections,"symbols":symbols,"u16":u16,"u32":u32,"u64":u64,"bounds":bounds}



def verify_linked(object_raw, native_raw, canonical, expected_metadata, metadata, relocations):
    original, native = elf_view(object_raw, 1), elf_view(native_raw, 2)
    ot, nt = original["sections"].get(".text"), native["sections"].get(".text")
    om, nm = original["sections"].get(".hia.abi"), native["sections"].get(".hia.abi")
    need(all(x is not None and x["type"] == 1 for x in (ot, nt, om, nm)) and
         ot["flags"] == nt["flags"] == 6, "PROGBITS text and metadata sections")
    need(ot["bytes"] == canonical["text"]["bytes"], "entire canonical text size")
    spans = {row["name"]: row for row in canonical["export_spans"]}
    anchors, bases = [], []
    for name in metadata["source_export_order"]:
        a, b = original["symbols"].get(name), native["symbols"].get(name)
        need(a is not None and b is not None and a["info"] == b["info"] == 18 and
             a["other"] == b["other"] == 0 and a["section"] == ot["index"] and
             b["section"] == nt["index"], "export function identity")
        need(a["value"] == spans[name]["offset"] and a["bytes"] == b["bytes"] ==
             spans[name]["bytes"], "complete canonical export anchor")
        bases.append(b["value"] - a["value"])
        anchors.append({"name": name, "object": a, "native": b})
    need(len(bases) == 2 and bases[0] == bases[1], "both exports anchor one complete object placement")
    base = bases[0]
    start = nt["offset"] + base - nt["address"]
    need(start >= nt["offset"] and start + ot["bytes"] <= nt["offset"] + nt["bytes"],
         "whole HIA text within native text")
    text = object_raw[ot["offset"]:ot["offset"] + ot["bytes"]]
    linked = native_raw[start:start + ot["bytes"]]
    need(identity(text) == canonical["text"], "whole canonical source text identity")
    need(relocations == object_relocations(object_raw, metadata,
         {"external_calls": 6}), "whole current original relocation table")
    segments = program_headers(native)
    targets = {}
    for name in metadata["source_import_order"]:
        symbol = native["symbols"].get(name)
        need(symbol is not None and symbol["info"] == 18 and symbol["other"] == 0 and
             symbol["section"] == nt["index"] and symbol["bytes"] > 0 and
             nt["address"] <= symbol["value"] and symbol["value"] + symbol["bytes"] <=
             nt["address"] + nt["bytes"], "complete native C sentinel function")
        need(symbol["value"] + symbol["bytes"] <= base or base + ot["bytes"] <= symbol["value"],
             "whole C sentinel span is outside the HIA object")
        sentinel_offset = nt["offset"] + symbol["value"] - nt["address"]
        mappings = [segment for segment in segments if segment["type"] == 1 and
                    segment["address"] <= symbol["value"] and symbol["value"] + symbol["bytes"] <=
                    segment["address"] + segment["file_bytes"] and segment["offset"] + symbol["value"] -
                    segment["address"] == sentinel_offset]
        need(len(mappings) == 1 and mappings[0]["flags"] == 5, "whole C sentinel has one exact nonwritable RX mapping")
        targets[name] = symbol
    target_spans = sorted((row["value"], row["value"] + row["bytes"]) for row in targets.values())
    need(len(target_spans) == 4 and all(a[1] <= b[0] for a, b in zip(target_spans, target_spans[1:])),
         "four distinct nonoverlapping C sentinel functions")
    rebuilt, checked = bytearray(text), []
    for record in relocations["records"]:
        offset = record["offset"]
        target = targets[record["symbol"]]["value"]
        place = base + offset
        displacement = target + record["addend"] - place
        need(-(1 << 31) <= displacement < (1 << 31), "resolved PLT32 fits signed32")
        expected = struct.pack("<i", displacement)
        actual = linked[offset:offset + 4]
        need(actual == expected and place + 4 + struct.unpack("<i", actual)[0] == target,
             "each native CALL satisfies full S+A-P and reaches its exact C sentinel")
        rebuilt[offset:offset + 4] = expected
        checked.append({**record, "S": target, "A": record["addend"], "P": place,
            "signed32_displacement": displacement, "native_operand_hex": actual.hex(),
            "native_target": targets[record["symbol"]]})
    need(bytes(rebuilt) == linked, "every text byte equals original except six exact four-byte relocations")
    need(om["flags"] == nm["flags"] == 0 and nm["address"] == 0 and nm["align"] == 8 and
         om["bytes"] == nm["bytes"] == len(expected_metadata) == 1952, "complete metadata dimensions")
    need(start + ot["bytes"] <= nm["offset"] or nm["offset"] + nm["bytes"] <= start,
         "whole HIA text and metadata file ranges are disjoint")
    object_metadata = object_raw[om["offset"]:om["offset"] + om["bytes"]]
    linked_metadata = native_raw[nm["offset"]:nm["offset"] + nm["bytes"]]
    need(object_metadata == linked_metadata == expected_metadata and
         identity(object_metadata) == canonical["metadata"], "all1952 metadata bytes preserved")
    covering = []
    for segment in segments:
        if segment["type"] != 1:
            continue
        left, right = segment["address"], segment["address"] + segment["memory_bytes"]
        if base < right and left < base + ot["bytes"]:
            need(segment["flags"] == 5, "every LOAD overlapping HIA text is readable executable and nonwritable")
            need(left <= base and base + ot["bytes"] <= left + segment["file_bytes"] and
                 segment["offset"] + base - left == start, "whole HIA text has exact RX file mapping")
            covering.append(segment)
    need(len(covering) == 1, "one exact complete RX HIA load mapping")
    dynamic = verify_runtime_relocations(native, segments, base, ot["bytes"], nm)
    return {"schema": "heptakernel.wait4-nochild-linked-bytes.v1",
        "status": "COMPLETE_RELOCATED_TEXT_AND_METADATA_PASS", "object": identity(object_raw),
        "native": identity(native_raw), "original_HIA_text": identity(text), "whole_linked_HIA_text": identity(linked),
        "complete_metadata": identity(linked_metadata), "export_anchors": anchors,
        "native_HIA_text_address": base, "external_relocations": checked,
        "external_call_count": 6, "relocation_slot_bytes": 24, "unchanged_text_bytes": len(text) - 24,
        "complete_text_reconstruction_equal": True, "C_sentinel_targets": targets,
        "RX_load": covering[0], "nonexecutable_stack": True, "runtime_relocations": dynamic,
        "reader_scope": "Pure complete saved-byte validation; no objdump, linker, Analyzer or native call.",
        "real_VFS_providers_or_32_90_object_runtime_qualified": False}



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
    """Validate every original archive file; copy only the complete bootstrap."""
    del repo
    ctx["restoration_started"] = True
    manifest = json_data(ctx["raw_inputs"]["archive_manifest"])
    expected = manifest["files"]
    need(len(expected) == manifest["file_count"] == 731 and
         manifest["total_raw_bytes"] == 54950668, "fixed complete731 manifest")
    ancestors = set()
    for name, row in expected.items():
        path = relative(name)
        need(set(row) == {"bytes", "mode", "sha256"} and type(row["bytes"]) is int and
             0 <= row["bytes"] <= MAX_FILE and type(row["mode"]) is str and
             re.fullmatch(r"0o[0-7]{3,4}", row["mode"]) is not None and
             type(row["sha256"]) is str and re.fullmatch(r"[0-9a-f]{64}", row["sha256"]) is not None,
             "exact bounded original member identity")
        for parent in path.parents:
            if parent.as_posix() != ".":
                ancestors.add(parent.as_posix())
    selected_names = {name for name in expected if name.startswith("bootstrap/")}
    need(len(selected_names) == 42 and sum(expected[name]["bytes"] for name in selected_names) == 9063145,
         "complete42 bootstrap files and bytes")
    need(sum(row["bytes"] for row in expected.values()) == 54950668, "complete original logical byte sum")
    charge(ctx)
    archive = ctx["raw_inputs"]["archive"]
    need(identity(archive) == ARCHIVE_INPUTS["archive"], "whole original XZ archive")
    decoder = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=128 * 1024 * 1024)
    expanded = decoder.decompress(archive, max_length=MAX_FILE + 1)
    need(decoder.eof and not decoder.unused_data and len(expanded) <= MAX_FILE and
         len(expanded) % 512 == 0, "single complete bounded XZ/TAR stream")
    seen, directories, selected_bytes = {}, {}, {}
    last_end, count = 0, 0
    ctx["restoration_progress"] = {"all731_verified": False, "regular_files_seen": 0,
        "regular_bytes_seen": 0, "selected_written": 0, "new_copy_mode": 0o600}
    with tarfile.open(fileobj=io.BytesIO(expanded), mode="r:") as tar:
        for member in tar:
            count += 1
            need(count <= 4096, "bounded archive member count")
            need(time.monotonic() < ctx["work_deadline"], "archive validation deadline")
            raw_name = member.name
            need(type(raw_name) is str and "\0" not in raw_name and "\\" not in raw_name, "archive member name")
            name = raw_name[2:] if raw_name.startswith("./") else raw_name
            if member.isdir():
                name = name.rstrip("/")
                if name in ("", "."):
                    name = "."
                else:
                    relative(name)
                need(member.size == 0 and (name == "." or name in ancestors) and
                     name not in directories and name not in seen, "bounded original directory")
                directories[name] = {"original_name": raw_name, "mode": member.mode}
                last_end = max(last_end, member.offset_data)
                continue
            need(member.type in (tarfile.REGTYPE, tarfile.AREGTYPE) and member.sparse is None,
                 "original archive regular files only; no links, devices or sparse members")
            relative(name)
            need(name in expected and name not in seen and name not in directories, "exact unique original file set")
            fixed = expected[name]
            need(member.size == fixed["bytes"] and member.mode == int(fixed["mode"], 8), "original TAR size and mode")
            need(member.offset_data >= 0 and member.offset_data + member.size <= len(expanded), "complete TAR file bounds")
            stream = tar.extractfile(member)
            need(stream is not None, "original regular stream")
            with stream:
                data = stream.read(member.size + 1)
            observed = identity(data)
            need(observed["bytes"] == fixed["bytes"] and observed["sha256"] == fixed["sha256"], "all original member bytes: " + name)
            end = member.offset_data + ((member.size + 511) // 512) * 512
            need(end <= len(expanded) and expanded[member.offset_data + member.size:end] ==
                 bytes(end - member.offset_data - member.size), "original zero TAR member padding")
            last_end = max(last_end, end)
            seen[name] = {"original_name": raw_name, "original_mode": member.mode, **observed}
            if name in selected_names:
                selected_bytes[name] = data
            if name in ("bootstrap/report.json", "qualification/report.json"):
                role = "bootstrap_report" if name.startswith("bootstrap/") else "qualification_report"
                need(data == ctx["raw_inputs"][role], "complete original report equals fixed retained input")
            ctx["restoration_progress"]["regular_files_seen"] += 1
            ctx["restoration_progress"]["regular_bytes_seen"] += len(data)
    need(set(seen) == set(expected) and len(seen) == 731 and
         sum(row["bytes"] for row in seen.values()) == 54950668, "all731 original files, set and bytes")
    need(last_end + 1024 <= len(expanded) and expanded[last_end:] == bytes(len(expanded) - last_end),
         "complete zero TAR EOF and trailing records")
    need(set(selected_bytes) == selected_names, "all42 selected bootstrap bytes retained")
    bootstrap = json_data(ctx["raw_inputs"]["bootstrap_report"])
    qualification = json_data(ctx["raw_inputs"]["qualification_report"])
    custody = json_data(ctx["raw_inputs"]["custody_report"])
    lock = json_data(ctx["raw_inputs"]["compiler_lock"])
    need(bootstrap["schema"] == "heptakernel.hia-link-disjoint-bootstrap.v1" and
         qualification["schema"] == "heptakernel.native-hia-link-disjoint.v1" and
         custody["schema"] == "heptakernel.native-hia-static-disjoint-evidence.v1" and
         all(report["status"] == "PASS" for report in (bootstrap, qualification, custody)), "complete historical report schemas")
    need(bootstrap["compiler_sha256"] == qualification["compiler_qualification"]["compiler_sha256"] ==
         custody["compiler_sha256"] == lock["compiler_sha256"] == COMPILER["sha256"], "complete historical compiler binding")
    need(bootstrap["compiler_source_sha256"] == qualification["compiler_qualification"]["compiler_source_sha256"] ==
         custody["compiler_source_sha256"] == lock["compiler_source_sha256"], "complete historical self-source binding")
    need(bootstrap["seed_source_sha256"] == custody["seed_source_sha256"] == lock["seed_source_sha256"] and
         bootstrap["upstream"]["commit"] == qualification["upstream"]["commit"] == lock["core_authoring_commit"],
         "complete seed and Core source binding")
    need(qualification["compiler_qualification"]["report_sha256"] ==
         identity(ctx["raw_inputs"]["bootstrap_report"])["sha256"], "qualification binds full bootstrap report")
    for role, source_report, count_expected, prefix in (
            ("bootstrap", bootstrap, 22, "bootstrap/inputs/"),
            ("qualification", qualification, 51, "qualification/inputs/")):
        inputs = source_report["source_inputs"]
        need(type(inputs) is dict and len(inputs) == count_expected, "complete original source input count")
        need({name[len(prefix):] for name in seen if name.startswith(prefix)} == set(inputs),
             "complete original input inventory: " + role)
        for name, digest in inputs.items():
            relative(name)
            need(seen[prefix + name]["sha256"] == digest, "original qualified source input: " + role + "/" + name)
    need(selected_bytes["bootstrap/inputs/compatibility/hia-link-disjoint-toolchain-lock.json"] ==
         ctx["raw_inputs"]["compiler_lock"], "current locked disjoint profile equals archived lock bytes")
    names = ("compiler-seed", "compiler", "compiler-rebuilt-1", "compiler-rebuilt-2")
    need(len(bootstrap["stages"]) == 4 and [row["name"] for row in bootstrap["stages"]] == list(names),
         "exact original four compiler observations")
    original_compiler = selected_bytes["bootstrap/compiler-rebuilt-2"]
    need(all(identity(original_compiler)[key] == value for key, value in COMPILER.items()), "fixed original compiler bytes")
    for name, stage in zip(names, bootstrap["stages"]):
        need(stage["exit"] == 0 and stage["bytes"] == COMPILER["bytes"] and
             stage["sha256"] == COMPILER["sha256"] and stage["empty_path"] is True, "historical compiler terminal and size")
        need(selected_bytes["bootstrap/" + name] == selected_bytes["bootstrap/" + name + ".stdout"] ==
             original_compiler and selected_bytes["bootstrap/" + name + ".stderr"] == b"", "four original images and complete original streams")
    seed = selected_bytes["bootstrap/candidate/candidate-seed.hepta"]
    self_source = selected_bytes["bootstrap/candidate/candidate-self.hepta"]
    need(identity(seed)["sha256"] == lock["seed_source_sha256"] and
         identity(self_source)["sha256"] == lock["compiler_source_sha256"], "complete original seed and self sources")
    seed_header, seed_body = seed.split(b"\n", 1)
    self_header, self_body = self_source.split(b"\n", 1)
    need(seed_header.decode("ascii") == lock["native_producer_input_header"] and
         self_header.decode("ascii") == lock["self_rebuild_input_header"] and seed_body == self_body and
         hashlib.sha256(seed_body).hexdigest() == bootstrap["bootstrap_body_sha256"], "only original bootstrap header differs")
    need(bootstrap["all_four_native_executables_byte_identical"] is True and bootstrap["native_successor_rebuilds"] == 3
         and bootstrap["source_and_producer_reread_unchanged"] is True and bootstrap["guest_executions"] == 0
         and qualification["all_sources_and_compilers_reread_unchanged"] is True and
         qualification["unchanged_HIALVW01_contract"] is True and qualification["guest_executions"] == 0,
         "historical qualification assertions retained without replay")
    ctx["restoration_progress"]["all731_verified"] = True
    verification = {"schema": "heptakernel.wait4-original-disjoint-archive-check.v1",
        "status": "ALL_ORIGINAL_ARCHIVE_FILES_BYTE_BOUND", "archive": identity(archive),
        "expanded_TAR": identity(expanded), "regular_files": 731, "regular_bytes": 54950668,
        "directory_entries": directories, "all_members": seen,
        "selected_bootstrap_files": 42, "selected_bootstrap_bytes": 9063145,
        "all_members_verified_before_first_restore_write": True, "original_source_bindings": {"bootstrap": 22, "qualification": 51},
        "original_modes_verified": True, "new_copy_mode": 0o600,
        "old_report_execution_replayed": False, "subject_calls": 0}
    receipt = put_json(ctx, "archive-member-verification.json", verification)
    root = ctx["output"] / "restored"
    need(not root.exists() and not root.is_symlink(), "fresh disjoint restoration root")
    for name in sorted(selected_bytes):
        put(ctx, "restored/" + name, selected_bytes[name], mode=0o600)
        ctx["restoration_progress"]["selected_written"] += 1
    rows = tree_rows(root, full=True)
    need(len(rows) == 42 and {Path(path).relative_to(root).as_posix() for path in rows} == selected_names,
         "complete42 new physical copies")
    for path, row in rows.items():
        name = Path(path).relative_to(root).as_posix()
        need(row["mode"] == 0o600 and exact_id(row) == exact_id(seen[name]), "whole restored copy bytes and explicit0600 mode")
    ctx["restored_initial"] = rows
    ctx["restoration"] = {"verification": receipt, "all42": rows, "all731_original_files_verified": True,
        "restored_bootstrap_files": 42, "restored_bootstrap_bytes": 9063145, "restored_mode": 0o600,
        "compiler_observed_identity": identity(original_compiler), "new_host_data_copies_only": True,
        "old_scene_continuity_claim": False, "new_bootstrap_runs": 0}
    return original_compiler



def run_component(ctx, repo):
    compiler_raw = restore_original(ctx, repo)
    need(all(identity(compiler_raw)[key] == value for key, value in COMPILER.items()), "exact original disjoint compiler")
    copied = {}
    for role, name in (("runner","runner.py"),("parent_runner","parent-hash-runner.py"),
                       ("owner","owner.py"),("frame","frame.py"),("archive","original-static-disjoint.tar.xz"),
                       ("archive_manifest","original-archive-manifest.json"),("bootstrap_report","original-bootstrap-report.json"),
                       ("qualification_report","original-qualification-report.json"),("custody_report","original-custody-report.json"),
                       ("compiler_lock","compiler-lock.json"),("candidate_abi","candidate-abi.json")):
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
    relocations = object_relocations(first, choice["metadata"], choice["profile"])
    ctx["canonical"], ctx["relocations"] = canonical, relocations
    ctx["object"] = put(ctx, "subject.o", first)
    put_json(ctx, "canonical-object.json", {"schema":"heptakernel.wait4-nochild-canonical.v1",
       "status":"DOUBLE_COMPILE_COMPLETE_CANONICAL_PASS","object":ctx["object"],
       "compiler":compiler_row,"source":identity(source),"canonical":canonical,"relocations":relocations,
       "compiler_profile":"hepta.hia.program.disjoint.v1","compiler_calls":2})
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
    linked = verify_linked(first, native_raw, canonical, ctx["expected_metadata"], choice["metadata"], relocations)
    ctx["linked"], ctx["native"] = linked, native_row
    put_json(ctx, "linked-bytes.json", linked)
    stdout, command = invoke(ctx, "native", "native", [str(native_path)], 60)
    need(stdout == ctx["expected_stdout"], "complete native stdout differs from fixed expectation")
    summary = parse_fixture_stdout(stdout)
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
    need(tree_rows(ctx["output"]/"restored", full=True) == ctx["restored_initial"], "complete restored42 unchanged")
    for row in ctx["copied_inputs"].values():
        need(read_whole(Path(row["path"]))[1] == row, "copied source/reference unchanged")
    return {"all_selected_inputs_and_six_tools_unchanged":True,"complete_restored42_unchanged":True,
            "copied_inputs_unchanged":True,"current":current,"old_VM_or_SDK_continuity_claim":False}



def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    component = "wait4"
    need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode and
         not sys.flags.optimize and __debug__, "use Python -I -S -B without optimization")
    need(sys.platform.startswith("linux") and sys.byteorder == "little" and os.uname().machine == "x86_64", "Linux x86-64 host")
    need(os.environ.get("GITHUB_RUN_ATTEMPT") == "1", "only the first CI run attempt")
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
        admit(ctx, repo, component)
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
            report = {"schema":"heptakernel.hia-wait4-nochild-tool-resolution-ci-result.v1",
                "campaign":CAMPAIGN,"prior_zero_subject_failure":ctx.get("prior_zero_subject_failure"),
                "tool_discovery_subprocesses":0,
                "status":"PASS" if succeeded else "FAIL","component":component,
                "request":ctx.get("request_row"),"selected_inputs":ctx.get("selected"),
                "new_host_tools":ctx.get("tools"),"restoration":ctx.get("restoration"),
                "restoration_progress":ctx.get("restoration_progress"),
                "subject_attempts":ctx["attempts"],"subject_launches":ctx["counts"],
                "commands":ctx["commands"],"canonical":ctx.get("canonical"),"relocations":ctx.get("relocations"),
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
                "standalone_finite_C_sentinel_scope_only":True,"default_bridge_replaced":False,
                "real_VFS_32_objects_qualified":False,"default_90_objects_qualified":False,
                "new_default_kernel_stack_proof":False,"real_Linux_task_wait_executed":False,
                "process_scope":"Four explicit subject commands maximum; GCC may run its normal observed toolchain children. Original subreaper/pidfd helper owns cleanup.",
                "github":{key:os.environ.get(key) for key in ("GITHUB_RUN_ID","GITHUB_RUN_ATTEMPT","GITHUB_SHA","GITHUB_JOB",
                    "GITHUB_REPOSITORY","GITHUB_REF","GITHUB_EVENT_NAME","GITHUB_WORKFLOW_REF","GITHUB_WORKFLOW_SHA")}}
            report_raw = (json.dumps(report,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
            if len(report_raw) > MAX_STREAM:
                succeeded = False
                overflow = put(ctx, "report-overflow.json", report_raw, working=False)
                report = {"schema":"heptakernel.hia-wait4-nochild-tool-resolution-ci-result.v1","status":"FAIL",
                    "campaign":CAMPAIGN,"prior_zero_subject_failure":ctx.get("prior_zero_subject_failure"),
                    "component":component,"error":{"type":"ReportSizeLimit",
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
    print(json.dumps({"status":"PASS" if succeeded else "FAIL","component":component,
                      "report":report_row,"subject_attempts":ctx["attempts"],"subject_launches":ctx["counts"]},sort_keys=True))
    return 0 if succeeded and report_row is not None else 1

if __name__ == "__main__":
    raise SystemExit(main())
