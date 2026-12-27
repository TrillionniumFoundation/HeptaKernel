#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay initialization, workload and selected nolibc boots from a single image."""
import argparse
import json
import lzma
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
from build_disk_init_credential_queries import digest, require
from runtime103_qmp_binding import strict_json
import replay_disk_init_integrated as base
import test_disk_init_compat_matrix as matrix
import test_disk_init_nolibc_cases as nolibc

CASES = tuple(base.boot.EXPECTED) + tuple(base.boot.LOW_MEMORY)
GROUPS = tuple(range(0, 20, 4))
EVIDENCE = ROOT / "validation/disk-init-compat-20261226"


class Program:
    def __init__(self, start, io=False):
        self.start, self.io = start, io

    def restore_disk(self, folder):
        with TemporaryDirectory() as tmp:
            _, disk, exe = nolibc.program(Path(tmp), nolibc.cases(None, self.io), self.start, self.io)
            shutil.copyfile(exe, folder / "init")
        return disk


def inventory(profile):
    families = matrix.FAMILIES.copy()
    cases = CASES
    if includes(profile, "callback"):
        cases = tuple(base.boot.EXPECTED) + (base.boot.RESUME,) + tuple(base.boot.LOW_MEMORY)
    if profile != "compat":
        selection = USER_COPY[profile]
        families.update(matrix.extra_programs(selection))
    if includes(profile, "snapshot"):
        if includes(profile, "pages"):
            import test_disk_init_mknod as node
            families["mknod"] = node
            if includes(profile, "snapcall"):
                import test_disk_init_memfd as memfd
                import test_disk_init_tmpfile as tmpfile
                families.update(memfd=memfd, tmpfile=tmpfile)
            if includes(profile, "request"):
                import test_disk_init_linkat as publish
                import test_disk_init_hardlinks as links
                families.update(linkat=publish, hardlinks=links)
            if includes(profile, "utimes"):
                import test_disk_init_utimes as times
                families["utimes"] = times
            if includes(profile, "xattr"):
                import test_disk_init_xattr as xattr
                families["xattr"] = xattr
            if includes(profile, "launch"):
                import test_disk_init_xattrat as at
                families["xattrat"] = at
            if includes(profile, "ofd"):
                import test_disk_init_ofd_locks as ofd
                families["ofd_locks"] = ofd
            if includes(profile, "callback"):
                import test_disk_init_posix_locks as posix
                families["posix_locks"] = posix
            if includes(profile, "frame"):
                import test_disk_init_fcntl_owner as owner
                families["fcntl_owner"] = owner
            if includes(profile, "observe"):
                import test_disk_init_file_status as status
                families["file_status"] = status
            if includes(profile, "prepare"):
                import test_disk_init_nonblock_open as nonblock
                families["nonblock_open"] = nonblock
            if includes(profile, "fdquery"):
                import test_disk_init_fd_queries as queries
                families["fd_queries"] = queries
            if includes(profile, "ram"):
                import test_disk_init_ram_advice as ram
                families["ram_advice"] = ram
        import test_disk_init_poll as poll
        families["poll"] = poll
        cases += (base.boot.SHORT,)
    if includes(profile, "select"):
        from types import SimpleNamespace
        import test_disk_init_select as select
        families["directory-chmod"] = SimpleNamespace(workload=families["file-modes"].directory_workload)
        families["select"] = select
        if includes(profile, "stop"):
            from disk_init_file_profile_regression import workloads
            for name, fn in workloads("flock" if includes(profile, "context") else selection).items():
                families[name] = SimpleNamespace(workload=fn)
            if includes(profile, "shrink"):
                last = next(name for label, name in (("socket_listen", "socket_listen"), ("socket_bind", "socket_bind"), ("socket_open", "socket_open"), ("socket_batch", "socket_batch"), ("socket_vectors", "socket_vectors"), ("socket_stat", "socket_stat"), ("socket_options", "socket_options"), ("socket_messages", "socket_messages"), ("socket_shutdown", "socket_shutdown"), ("socket_names", "socket_names"), ("socket_pair", "socket_pair"), ("inotify_close", "inotify_close"), ("short_file_ops", "inotify_oneshot"), ("short_views", "inotify_oneshot"), ("loader_claim", "inotify_oneshot"), ("inotify_oneshot", "inotify_oneshot"), ("inotify_watch", "inotify_watch"), ("snapshot_copy", "inotify_init"), ("inotify_init", "inotify_init"), ("pipe_control", "pipe_control"), ("snapshot_direct", "pipe_vmsplice"), ("pipe_vmsplice", "pipe_vmsplice"), ("block_pages", "pipe_splice"), ("pipe_splice", "pipe_splice"), ("snapshot_start", "pipe_vectors"), ("pipe_vectors", "pipe_vectors"), ("pipe_pair", "pipe_pair"), ("block_elf", "event_ops"), ("block_memory", "event_ops"), ("block14", "event_ops"), ("block_pmm", "event_ops"), ("event_ops", "event_ops"), ("event_select", "event_select"), ("block12", "signalfd"), ("signalfd", "signalfd"), ("timerfd", "timerfd"), ("bootview", "event_pollfd"), ("event_pollfd", "event_pollfd"), ("event_edge", "event_edge"), ("event_oneshot", "event_oneshot"), ("event_pwait", "event_pwait"), ("native_constructors", "event_poll"), ("event_poll", "event_poll"), ("bootdata", "event_vectors"), ("event_vectors", "event_vectors"), ("event_counter", "event_counter"), ("trapbank", "keep_caps"), ("keep_caps", "keep_caps"), ("start32", "queued_signals"), ("bootroot_signals", "queued_signals"), ("bootroot", "msg_info"), ("native_callback", "msg_info"), ("queued_signals", "queued_signals"), ("pidfd_signal", "pidfd_signal"), ("process_advice", "process_advice"), ("zero_sleep", "zero_sleep"), ("timer_disarm", "timer_disarm"), ("posix_timer", "posix_timer"), ("shm_lock", "shm_lock"), ("sem_key", "sem_key"), ("shm_info", "shm_info"), ("shm_segment", "shm_segment"), ("msg_key", "msg_key"), ("msg_copy", "msg_copy"), ("captureview", "msg_info"), ("trap_direct", "msg_info"), ("faultgate", "msg_info"), ("msg_info", "msg_info"), ("msg_receive", "msg_receive"), ("msg_send", "msg_send"), ("msg_queue", "msg_queue"), ("sem_info", "sem_info"), ("sem_metadata", "sem_metadata"), ("sem_undo", "sem_undo"), ("semop", "semop"), ("frametail", "semaphore"), ("boottail", "semaphore"), ("haltstop", "semaphore"), ("haltframe", "semaphore"), ("semaphore", "semaphore"), ("mdwe", "mdwe"), ("private_resources", "private_resources"), ("task_policy", "task_policy"), ("memory_seal", "memory_seal"), ("ustat", "ustat"), ("file_handle", "file_handle"), ("listns", "listns"), ("bootpair", "statmount"), ("statmount", "statmount"), ("listmount", "listmount"), ("file_attr_path", "file_attr_path"), ("file_attr", "file_attr"), ("cachestat", "cachestat"), ("accounting", "accounting_ops"), ("itimer", "itimer"), ("membarrier", "membarrier"), ("personality", "personality"), ("sysfs", "sysfs"), ("lockall", "lockall"), ("memlimit", "memlock_limit"), ("kcmp", "kcmp"), ("migrate", "migrate_pages"), ("home", "home_node"), ("move", "move_pages"), ("mbind", "mbind"), ("mempolicy", "mempolicy"), ("locks", "page_locks"), ("advice", "madvise"), ("resident", "resident_pages"), ("altstack", "sigaltstack"), ("rseq", "rseq"), ("process", "process_ops"), ("selfio", "process_vm"), ("children", "child_processes"), ("chown", "chown"), ("identity", "identity_controls"), ("caps", "capabilities"), ("vector", "futex_vector"), ("futex", "futex_words"), ("threads", "thread_addresses"), ("affinity", "scheduler_cpu"), ("attributes", "scheduler_attr"), ("policy", "scheduler_policy"), ("priority", "priorities"), ("status", "open_status"), ("execseal", "memfd_exec"), ("grow", "memfd_grow"),
                            ("write", "memfd_write"), ("shrink", "memfd_shrink")) if includes(profile, label))
                current = workloads(last)
                for name in matrix.FILE_COUNTS:
                    if name in current:
                        families[name] = SimpleNamespace(workload=current[name])
    if includes(profile, "exec"):
        cases += (base.boot.MISSING,)
    if includes(profile, "request"):
        cases += (base.boot.MISSING_VFS,)
    programs = {f"nolibc/group-{i:02}": Program(i) for i in GROUPS}
    if includes(profile, "loader"):
        programs.update({f"io/group-{i:02}": Program(i, True) for i in range(0, len(nolibc.IO_LINES), 4)})
    return families, cases, families | programs


# Native providers, assembly entries, traced calls, workload syscalls, host frames, Linux checks.
EXPECTED = {"compat": (104, 27, 84, 462, 44159, 4924),
            "access": (106, 25, 148, 666, 66302, 10414),
            "snapshot": (107, 24, 202, 718, 70636, 11438),
            "select": (108, 23, 218, 916, 90679, 18189),
            "exec": (110, 21, 274, 916, 90679, 18189),
            "stop": (109, 20, 302, 1190, 105147, 21227),
            "context": (109, 19, 310, 1304, 117520, 23087),
            "loader": (110, 19, 318, 1346, 125994, 24725),
            "pages": (112, 18, 326, 1426, 129185, 26779),
            "snapcall": (112, 17, 326, 1588, 134523, 28006),
            "request": (112, 16, 412, 1734, 138482, 28750),
            "utimes": (112, 16, 412, 1788, 141114, 29262),
            "xattr": (112, 16, 412, 1862, 146322, 30396),
            "launch": (112, 15, 416, 1912, 149132, 31449),
            "fault": (113, 14, 424, 1912, 149132, 31449),
            "ofd": (114, 14, 424, 1978, 153312, 32372),
            "callback": (115, 13, 514, 2042, 155996, 33815),
            "frame": (116, 12, 526, 2114, 159398, 34145),
            "observe": (116, 11, 532, 2186, 163053, 34685),
            "prepare": (117, 10, 538, 2254, 164684, 35741),
            "fdquery": (117, 10, 538, 2340, 168384, 37523),
            "ram": (117, 10, 538, 2418, 171654, 40751),
            "admit": (118, 9, 558, 2418, 171654, 40751),
            "route": (118, 9, 558, 2418, 171654, 40751),
            "shrink": (118, 9, 558, 2500, 174934, 41471),
            "entry": (119, 8, 570, 2500, 174934, 41471),
            "write": (119, 8, 570, 2574, 176703, 42335),
            "fetch": (119, 8, 592, 2574, 176703, 42335),
            "grow": (119, 8, 592, 2656, 178614, 43301),
            "image": (120, 7, 606, 2656, 178614, 43301),
            "execseal": (120, 7, 606, 2736, 191192, 55719),
            "memory": (120, 7, 642, 2736, 191192, 55719),
            "status": (120, 7, 642, 2808, 205000, 69447),
            "early": (121, 6, 676, 2808, 205000, 69447),
            "priority": (121, 6, 676, 2876, 209302, 70642),
            "policy": (121, 6, 676, 2946, 218687, 70837),
            "attributes": (121, 6, 676, 3002, 220363, 71136),
            "claim": (121, 6, 708, 3002, 220363, 71136),
            "affinity": (121, 6, 708, 3052, 222285, 71224),
            "threads": (121, 6, 708, 3096, 227047, 71509),
            "pipeline": (122, 5, 748, 3096, 227047, 71509),
            "parser": (122, 5, 782, 3096, 227047, 71509),
            "futex": (122, 5, 782, 3154, 234150, 72975),
            "vector": (122, 5, 782, 3206, 235946, 73580),
            "caps": (122, 5, 782, 3248, 238129, 73703),
            "identity": (122, 5, 782, 3318, 242917, 74151),
            "chown": (122, 5, 782, 3378, 248580, 75033),
            "children": (122, 5, 782, 3426, 256530, 76951),
            "flow": (122, 4, 804, 3426, 256530, 76951),
            "selfio": (122, 4, 804, 3458, 260640, 77685),
            "faultstop": (122, 3, 804, 3458, 260640, 77685),
            "ingress": (122, 3, 804, 3458, 260640, 77685),
            "tables": (122, 3, 804, 3458, 260640, 77685),
            "records": (122, 3, 804, 3458, 260640, 77685),
            "initialized": (122, 3, 904, 3458, 260640, 77685),
            "process": (123, 3, 904, 3502, 265278, 77979),
            "rseq": (123, 3, 904, 3540, 270791, 78375),
            "altstack": (123, 3, 904, 3570, 274142, 78591),
            "spans": (123, 3, 940, 3570, 274142, 78591),
            "resident": (123, 3, 940, 3606, 281338, 78951),
            "pmm": (123, 3, 1322, 3606, 281338, 78951),
            "advice": (123, 3, 1322, 3640, 288556, 79167),
            "locks": (123, 3, 1322, 3682, 301335, 79643),
            "arguments": (123, 3, 1322, 3682, 301335, 79643),
            "mempolicy": (123, 3, 1322, 3762, 310096, 80001),
            "mbind": (123, 3, 1322, 3828, 319127, 80819),
            "stubs": (123, 3, 1322, 3828, 319127, 80819),
            "bootvector": (123, 3, 1322, 3828, 319127, 80819),
            "move": (123, 3, 1322, 3860, 325070, 80958),
            "home": (123, 3, 1322, 3906, 331125, 81543),
            "migrate": (123, 3, 1322, 3942, 337826, 81759),
            "kcmp": (123, 3, 1322, 3992, 343174, 83010),
            "framevector": (123, 3, 1328, 3992, 343174, 83010),
            "memlimit": (123, 3, 1328, 4034, 351593, 83136),
            "stopvector": (123, 3, 1344, 4034, 351593, 83136),
            "lockall": (123, 3, 1344, 4076, 355809, 83254),
            "sysfs": (123, 3, 1344, 4106, 364059, 83294),
            "personality": (123, 3, 1344, 4142, 368433, 83486),
            "framepair": (123, 3, 1344, 4142, 368433, 83486),
            "membarrier": (123, 3, 1344, 4190, 393019, 83712),
            "directframe": (123, 3, 1344, 4190, 393019, 83712),
            "itimer": (123, 3, 1344, 4234, 397745, 84239),
            "accounting": (124, 3, 1344, 4268, 402385, 84700),
            "cachestat": (124, 3, 1344, 4314, 412350, 85660),
            "file_attr": (124, 3, 1344, 4360, 421076, 86006),
            "file_attr_path": (124, 3, 1344, 4398, 426917, 86681),
            "listmount": (124, 3, 1344, 4434, 435703, 86840),
            "statmount": (124, 3, 1344, 4468, 442331, 87170),
            "bootpair": (124, 3, 1344, 4468, 442331, 87170),
            "listns": (124, 3, 1344, 4506, 454254, 87488),
            "file_handle": (124, 3, 1344, 4550, 465285, 88022),
            "ustat": (124, 3, 1344, 4608, 472478, 88152),
            "memory_seal": (124, 3, 1344, 4662, 489553, 88430),
            "task_policy": (124, 3, 1344, 4718, 499665, 89782),
            "private_resources": (124, 3, 1344, 4764, 503894, 90157),
            "mdwe": (124, 3, 1344, 4804, 511286, 90537),
            "semaphore": (124, 3, 1344, 4854, 525413, 90646),
            "haltframe": (124, 3, 1344, 4854, 525413, 90646),
            "haltstop": (124, 2, 1312, 4854, 525413, 90646),
            "boottail": (124, 1, 1298, 4854, 525413, 90646),
            "frametail": (124, 0, 1292, 4854, 525413, 90646),
            "semop": (124, 0, 1292, 4904, 532327, 91167),
            "sem_undo": (124, 0, 1292, 4952, 536146, 91227),
            "sem_metadata": (124, 0, 1292, 5000, 547684, 91298),
            "sem_info": (124, 0, 1292, 5028, 558284, 91430),
            "msg_queue": (124, 0, 1292, 5068, 571816, 91599),
            "msg_send": (124, 0, 1292, 5108, 580033, 91769),
            "msg_receive": (124, 0, 1292, 5152, 590771, 91945),
            "msg_info": (124, 0, 1292, 5190, 600394, 92073),
            "faultgate": (124, 0, 1292, 5190, 600394, 92073),
            "trap_direct": (124, 0, 1292, 5190, 600394, 92073),
            "captureview": (124, 0, 1292, 5190, 600394, 92073),
            "msg_copy": (124, 0, 1292, 5220, 609381, 92261),
            "msg_key": (124, 0, 1292, 5264, 617794, 92392),
            "shm_segment": (124, 0, 1292, 5306, 631895, 92587),
            "shm_info": (124, 0, 1292, 5342, 641433, 92713),
            "sem_key": (124, 0, 1292, 5386, 650374, 92806),
            "shm_lock": (124, 0, 1292, 5428, 671614, 92846),
            "posix_timer": (124, 0, 1292, 5464, 684765, 92929),
            "timer_disarm": (124, 0, 1292, 5498, 695411, 93101),
            "zero_sleep": (124, 0, 1292, 5534, 707210, 93631),
            "process_advice": (124, 0, 1292, 5568, 720868, 93857),
            "pidfd_signal": (124, 0, 1292, 5594, 739824, 93921),
            "queued_signals": (124, 0, 1292, 5620, 752294, 93975),
            "native_callback": (124, 0, 1292, 5190, 600394, 92073),
            "bootroot": (124, 0, 1292, 5190, 600394, 92073),
            "bootroot_signals": (124, 0, 1292, 5620, 752294, 93975),
            "start32": (124, 0, 1292, 5620, 752294, 93975),
            "keep_caps": (124, 0, 1292, 5654, 756986, 94018),
            "trapbank": (124, 0, 1292, 5654, 756986, 94018),
            "event_counter": (124, 0, 1292, 5730, 766557, 94170),
            "event_vectors": (124, 0, 1292, 5760, 775336, 94374),
            "bootdata": (124, 0, 1292, 5760, 775336, 94374),
            "event_poll": (124, 0, 1292, 5828, 785337, 94560),
            "native_constructors": (124, 0, 1292, 5828, 785337, 94560),
            "event_pwait": (124, 0, 1292, 5880, 794490, 94719),
            "event_oneshot": (124, 0, 1292, 5926, 807756, 94885),
            "event_edge": (124, 0, 1292, 5978, 819420, 95695),
            "event_pollfd": (124, 0, 1292, 6018, 825254, 95855),
            "bootview": (124, 0, 1280, 6018, 825254, 95855),
            "timerfd": (124, 0, 1280, 6078, 834185, 96195),
            "signalfd": (124, 0, 1280, 6128, 844543, 96288),
            "block12": (124, 0, 1280, 6128, 844543, 96288),
            "event_select": (124, 0, 1280, 6168, 851331, 96697),
            "event_ops": (125, 0, 1280, 6198, 853315, 96942),
            "block_pmm": (125, 0, 1280, 6198, 853315, 96942),
            "block14": (125, 0, 1280, 6198, 853315, 96942),
            "block_memory": (125, 0, 1936, 6198, 853315, 96942),
            "block_elf": (125, 0, 1982, 6198, 853315, 96942),
            "pipe_pair": (125, 0, 1982, 6256, 857597, 97201),
            "pipe_vectors": (125, 0, 1982, 6286, 866185, 97369),
            "snapshot_start": (125, 0, 2046, 6286, 866185, 97369),
            "pipe_splice": (125, 0, 2046, 6330, 866866, 97500),
            "block_pages": (125, 0, 2160, 6330, 866866, 97500),
            "pipe_vmsplice": (125, 0, 2160, 6356, 867684, 97658),
            "snapshot_direct": (125, 0, 2176, 6356, 867684, 97658),
            "pipe_control": (125, 0, 2176, 6396, 876064, 97834),
            "inotify_init": (125, 0, 2176, 6432, 877791, 97967),
            "snapshot_copy": (125, 0, 2176, 6432, 877791, 97967),
            "inotify_watch": (125, 0, 2176, 6490, 879051, 98025),
            "inotify_oneshot": (125, 0, 2176, 6526, 879281, 98255),
            "loader_claim": (125, 0, 2218, 6526, 879281, 98255),
            "short_views": (125, 0, 2218, 6526, 879281, 98255),
            "short_file_ops": (125, 0, 2218, 6526, 879281, 98255),
            "inotify_close": (125, 0, 2218, 6558, 880169, 99143),
            "socket_pair": (125, 0, 2218, 6606, 884629, 99437),
            "socket_names": (125, 0, 2218, 6634, 885709, 99587),
            "socket_shutdown": (125, 0, 2218, 6676, 887539, 101411),
            "socket_messages": (125, 0, 2218, 6710, 888235, 101911),
            "socket_options": (125, 0, 2218, 6740, 889837, 103337),
            "socket_stat": (125, 0, 2218, 6766, 890483, 103371),
            "socket_vectors": (125, 0, 2218, 6792, 890975, 103549),
            "socket_batch": (125, 0, 2218, 6816, 891409, 103715),
            "socket_open": (125, 0, 2218, 6854, 892014, 104255),
            "socket_bind": (125, 0, 2218, 6888, 892855, 104445),
            "socket_listen": (125, 0, 2218, 6920, 894111, 105701)}
USER_COPY = {"compat": None, "access": "access", "snapshot": "access", "select": "openat2",
             "exec": "openat2", "stop": "statfs", "context": "sigmask", "loader": "signal-wait", "pages": "signal-wait",
             "snapcall": "signal-wait", "request": "signal-wait", "utimes": "signal-wait",
             "xattr": "signal-wait", "launch": "signal-wait", "fault": "signal-wait", "ofd": "signal-wait", "callback": "signal-wait", "frame": "signal-wait", "observe": "signal-wait", "prepare": "signal-wait", "fdquery": "signal-wait", "ram": "signal-wait", "admit": "signal-wait", "route": "signal-wait", "shrink": "signal-wait", "entry": "signal-wait", "write": "signal-wait", "fetch": "signal-wait", "grow": "signal-wait", "image": "signal-wait", "execseal": "signal-wait", "memory": "signal-wait", "status": "signal-wait", "early": "signal-wait", "priority": "signal-wait", "policy": "signal-wait", "attributes": "signal-wait", "claim": "signal-wait", "affinity": "signal-wait", "threads": "signal-wait", "pipeline": "signal-wait", "parser": "signal-wait", "futex": "signal-wait", "vector": "signal-wait", "caps": "signal-wait", "identity": "signal-wait", "chown": "signal-wait", "children": "signal-wait", "flow": "signal-wait", "selfio": "signal-wait", "faultstop": "signal-wait", "ingress": "signal-wait", "tables": "signal-wait", "records": "signal-wait", "initialized": "signal-wait", "process": "signal-wait", "rseq": "signal-wait", "altstack": "signal-wait", "spans": "signal-wait", "resident": "signal-wait", "pmm": "signal-wait", "advice": "signal-wait", "locks": "signal-wait", "arguments": "signal-wait", "mempolicy": "signal-wait", "mbind": "signal-wait", "stubs": "signal-wait", "bootvector": "signal-wait", "move": "signal-wait", "home": "signal-wait", "migrate": "signal-wait", "kcmp": "signal-wait", "framevector": "signal-wait", "memlimit": "signal-wait", "stopvector": "signal-wait", "lockall": "signal-wait", "sysfs": "signal-wait", "personality": "signal-wait", "framepair": "signal-wait", "membarrier": "signal-wait", "directframe": "signal-wait", "itimer": "signal-wait", "accounting": "signal-wait", "cachestat": "signal-wait", "file_attr": "signal-wait", "file_attr_path": "signal-wait", "listmount": "signal-wait", "statmount": "signal-wait", "bootpair": "signal-wait", "listns": "signal-wait", "file_handle": "signal-wait", "ustat": "signal-wait", "memory_seal": "signal-wait", "task_policy": "signal-wait", "private_resources": "signal-wait", "mdwe": "signal-wait", "semaphore": "signal-wait", "haltframe": "signal-wait", "haltstop": "signal-wait", "boottail": "signal-wait", "frametail": "signal-wait", "semop": "signal-wait", "sem_undo": "signal-wait", "sem_metadata": "signal-wait", "sem_info": "signal-wait", "msg_queue": "signal-wait", "msg_send": "signal-wait", "msg_receive": "signal-wait", "msg_info": "signal-wait", "faultgate": "signal-wait", "trap_direct": "signal-wait", "captureview": "signal-wait", "msg_copy": "signal-wait", "msg_key": "signal-wait", "shm_segment": "signal-wait", "shm_info": "signal-wait", "sem_key": "signal-wait", "shm_lock": "signal-wait", "posix_timer": "signal-wait", "timer_disarm": "signal-wait", "zero_sleep": "signal-wait", "process_advice": "signal-wait", "pidfd_signal": "signal-wait", "queued_signals": "signal-wait", "native_callback": "signal-wait", "bootroot": "signal-wait", "bootroot_signals": "signal-wait", "start32": "signal-wait", "keep_caps": "signal-wait", "trapbank": "signal-wait", "event_counter": "signal-wait", "event_vectors": "signal-wait", "bootdata": "signal-wait", "event_poll": "signal-wait", "native_constructors": "signal-wait", "event_pwait": "signal-wait", "event_oneshot": "signal-wait", "event_edge": "signal-wait", "event_pollfd": "signal-wait", "bootview": "signal-wait", "timerfd": "signal-wait", "signalfd": "signal-wait", "block12": "signal-wait", "event_select": "signal-wait", "event_ops": "signal-wait", "block_pmm": "signal-wait", "block14": "signal-wait", "block_memory": "signal-wait", "block_elf": "signal-wait", "pipe_pair": "signal-wait", "pipe_vectors": "signal-wait", "snapshot_start": "signal-wait", "pipe_splice": "signal-wait", "block_pages": "signal-wait", "pipe_vmsplice": "signal-wait", "snapshot_direct": "signal-wait", "pipe_control": "signal-wait", "inotify_init": "signal-wait", "snapshot_copy": "signal-wait", "inotify_watch": "signal-wait", "inotify_oneshot": "signal-wait", "loader_claim": "signal-wait", "short_views": "signal-wait", "short_file_ops": "signal-wait", "inotify_close": "signal-wait", "socket_pair": "signal-wait", "socket_names": "signal-wait", "socket_shutdown": "signal-wait", "socket_messages": "signal-wait", "socket_options": "signal-wait", "socket_stat": "signal-wait", "socket_vectors": "signal-wait", "socket_batch": "signal-wait", "socket_open": "signal-wait", "socket_bind": "signal-wait", "socket_listen": "signal-wait"}


# Each named campaign retains the preceding boot and user workloads.
def includes(profile, first):
    sequence = tuple(EXPECTED)
    return sequence.index(profile) >= sequence.index(first)


def evidence_dir(profile):
    if profile == "compat":
        return EVIDENCE
    return ROOT / f"validation/disk-init-{profile}-20261226"


def capture(build, wrapper, boots, queries, programs, query_qemu, profile="compat", io_dir=None):
    families, cases, combined = inventory(profile)
    packed = base.capture(build, wrapper, boots, queries, families=families, cases=cases, snapshots=includes(profile, "snapshot_copy"))
    entries = strict_json(lzma.decompress(packed))
    require(base.matrix.hash_file(wrapper) == base.matrix.hash_file(query_qemu), "QEMU wrapper differs")
    for name in base.layout(combined, cases, snapshots=includes(profile, "snapshot_copy")):
        if name in entries and name.endswith("/run.json"):
            entries[name] = base.translate(entries[name], [(str(query_qemu), "@QEMU@")])
        if name.startswith(("query/nolibc/", "query/io/")):
            _, kind, relative = name.split("/", 2)
            folder = programs if kind == "nolibc" else io_dir
            text = (folder / relative).read_bytes().decode()
            if name.endswith("/run.json"):
                text = base.translate(text, [(str(query_qemu), "@QEMU@"), (str(folder), "@QUERY@/" + kind)])
            entries[name] = text
    return lzma.compress(json.dumps(entries, sort_keys=True, separators=(",", ":")).encode())


def selected(build, folder, wrapper, io=False):
    names = nolibc.cases(None, io)
    lines = nolibc.IO_LINES if io else nolibc.LINES
    results, hashes = [], []
    for i in range(0, len(names), 4):
        directory = folder / f"group-{i:02}"
        base.matrix.verify_images(directory, build["link"])
        # Execute only a local rebuild of the fixture, never captured machine code.
        with TemporaryDirectory(dir=folder) as tmp:
            _, disk, exe = nolibc.program(Path(tmp), names, i, io)
            require(exe.read_bytes() == (directory / "init").read_bytes(), "generated executable differs")
            hashes.append(digest(exe.read_bytes()))
            if io:
                for name in ("alpha", "beta"):
                    (Path(tmp) / name).touch(exist_ok=False)
            proc = subprocess.run([exe], cwd=tmp, capture_output=True, timeout=10)
            require(not proc.stdout and not proc.stderr, "unexpected program output")
            observed = {"linux": nolibc.decode(proc.returncode)}
        for board in base.BOARDS:
            require((directory / board / "disk.img").read_bytes() == disk, "selected disk changed")
            state, task, _, _ = base.guest.observe(directory, board, wrapper)
            require(task[0] == 1 and task[2:] == [60, 0] and state[27:29] == [task[1], 60]
                    and state[4] == state[5] + 1 and state[5] >= 4, "incomplete program")
            observed[board] = nolibc.decode(task[1])
        for j in range(4):
            results.append(dict(id=names[i+j], line=lines[i+j],
                                **{name: values[j] for name, values in observed.items()}))
    require(all(row["linux"] == row["pc"] == row["q35"] == "PASS" for row in results),
            "selected expression mismatch")
    return dict(boots=2*len(hashes), cases=results, elf_sha256=hashes, upstream_sha256=nolibc.UPSTREAM,
                scope=f"{len(names)} extracted nolibc expressions in a freestanding adapter")


def verify(raw, build, wrapper, profile="compat", volume=None):
    families, cases, combined = inventory(profile)
    objects, assembly, traced, syscalls, frames, checks = EXPECTED[profile]
    report = matrix.verify(build)
    image = report["link"]["image_sha256"]
    require(report["link"]["native_objects"] == objects and report["link"]["assembly_calls"] == assembly
            and report.get("poll", False) == includes(profile, "snapshot")
            and report.get("select", False) == includes(profile, "select")
            and ("capture_admit" in report["link"]) == includes(profile, "exec")
            and ("exec_result" in report["link"]) == includes(profile, "exec")
            and ("stop_outcome" in report["link"]) == includes(profile, "stop")
            and ("context_sha256" in report["link"].get("anon_stack", {})) == includes(profile, "context")
            and ("slots" in report["link"].get("short_select", {})) == includes(profile, "socket_options")
            and ("slots" in report["link"].get("short_views", {})) == includes(profile, "socket_options")
            and ("slots" in report["link"].get("short_file_ops", {})) == includes(profile, "socket_options")
            and ("slots" in report["link"].get("short_vm_frame", {})) == includes(profile, "socket_stat")
            and ("slot_tlb" in report["link"].get("snapshot_import", {})) == includes(profile, "socket_stat")
            and ("short_vm_frame" in report["link"]) == includes(profile, "socket_shutdown")
            and ("slots" in report["link"].get("short_user_views", {})) == includes(profile, "socket_messages")
            and ("short_user_views" in report["link"]) == includes(profile, "socket_names")
            and ("short_select" in report["link"]) == includes(profile, "socket_names")
            and ("short_io" in report["link"]) == includes(profile, "socket_names")
            and ("short_vm" in report["link"]) == includes(profile, "socket_names")
            and ("direct_edges" in report["link"].get("short_views", {})) == includes(profile, "socket_names")
            and ("short_file_ops" in report["link"]) == includes(profile, "short_file_ops")
            and ("short_views" in report["link"]) == includes(profile, "short_views")
            and ("loader_claim" in report["link"].get("loader_context", {})) == includes(profile, "loader_claim")
            and ("loader_context" in report["link"]) == includes(profile, "loader")
            and ("pages_loader" in report["link"]) == includes(profile, "pages")
            and ("file_operations" in report["link"]) == includes(profile, "pages")
            and report["link"].get("timer_handoff", {}).get("fixed_roots", False) == includes(profile, "pages")
            and report["link"]["boot_resources"].get("reads_snapshot", False) == includes(profile, "snapcall")
            and report["link"].get("file_operations", {}).get("profile") == {"snapcall": "tmpfile", "request": "hardlinks", "utimes": "utimes", "xattr": "xattr", "launch": "xattrat", "fault": "xattrat", "ofd": "ofd_locks", "callback": "posix_locks", "frame": "fcntl_owner", "observe": "file_status", "prepare": "nonblock_open", "fdquery": "fd_queries", "ram": "ram_advice", "admit": "ram_advice", "route": "metadata_route", "shrink": "memfd_shrink", "entry": "memfd_shrink", "write": "memfd_write", "fetch": "memfd_write", "grow": "memfd_grow", "image": "memfd_grow", "execseal": "memfd_exec", "memory": "memfd_exec", "status": "open_status", "early": "open_status", "priority": "priorities", "policy": "scheduler_policy", "attributes": "scheduler_attr", "claim": "scheduler_attr", "affinity": "scheduler_cpu", "threads": "thread_addresses", "pipeline": "thread_addresses", "parser": "thread_addresses", "futex": "futex_words", "vector": "futex_vector", "caps": "capabilities", "identity": "identity_controls", "chown": "chown", "children": "child_processes", "flow": "child_processes", "selfio": "process_vm", "faultstop": "process_vm", "ingress": "process_vm", "tables": "process_vm", "records": "process_vm", "initialized": "process_vm", "process": "process_ops", "rseq": "rseq", "altstack": "sigaltstack", "spans": "sigaltstack", "resident": "resident_pages", "pmm": "resident_pages", "advice": "madvise", "locks": "page_locks", "arguments": "page_locks", "mempolicy": "mempolicy", "mbind": "mbind", "stubs": "mbind", "bootvector": "mbind", "move": "move_pages", "home": "home_node", "migrate": "migrate_pages", "kcmp": "kcmp", "framevector": "kcmp", "memlimit": "memlock_limit", "stopvector": "memlock_limit", "lockall": "lockall", "sysfs": "sysfs", "personality": "personality", "framepair": "personality", "membarrier": "membarrier", "directframe": "membarrier", "itimer": "itimer", "accounting": "accounting_ops", "cachestat": "cachestat", "file_attr": "file_attr", "file_attr_path": "file_attr_path", "listmount": "listmount", "statmount": "statmount", "bootpair": "statmount", "listns": "listns", "file_handle": "file_handle", "ustat": "ustat", "memory_seal": "memory_seal", "task_policy": "task_policy", "private_resources": "private_resources", "mdwe": "mdwe", "semaphore": "semaphore", "haltframe": "semaphore", "haltstop": "semaphore", "boottail": "semaphore", "frametail": "semaphore", "semop": "semop", "sem_undo": "sem_undo", "sem_metadata": "sem_metadata", "sem_info": "sem_info", "msg_queue": "msg_queue", "msg_send": "msg_send", "msg_receive": "msg_receive", "msg_info": "msg_info", "faultgate": "msg_info", "trap_direct": "msg_info", "captureview": "msg_info", "msg_copy": "msg_copy", "msg_key": "msg_key", "shm_segment": "shm_segment", "shm_info": "shm_info", "sem_key": "sem_key", "shm_lock": "shm_lock", "posix_timer": "posix_timer", "timer_disarm": "timer_disarm", "zero_sleep": "zero_sleep", "process_advice": "process_advice", "pidfd_signal": "pidfd_signal", "queued_signals": "queued_signals", "native_callback": "msg_info", "bootroot": "msg_info", "bootroot_signals": "queued_signals", "start32": "queued_signals", "keep_caps": "keep_caps", "trapbank": "keep_caps", "event_counter": "event_counter", "event_vectors": "event_vectors", "bootdata": "event_vectors", "event_poll": "event_poll", "native_constructors": "event_poll", "event_pwait": "event_pwait", "event_oneshot": "event_oneshot", "event_edge": "event_edge", "event_pollfd": "event_pollfd", "bootview": "event_pollfd", "timerfd": "timerfd", "signalfd": "signalfd", "block12": "signalfd", "event_select": "event_select", "event_ops": "event_ops", "block_pmm": "event_ops", "block14": "event_ops", "block_memory": "event_ops", "block_elf": "event_ops", "pipe_pair": "pipe_pair", "pipe_vectors": "pipe_vectors", "snapshot_start": "pipe_vectors", "pipe_splice": "pipe_splice", "block_pages": "pipe_splice", "pipe_vmsplice": "pipe_vmsplice", "snapshot_direct": "pipe_vmsplice", "pipe_control": "pipe_control", "inotify_init": "inotify_init", "snapshot_copy": "inotify_init", "inotify_watch": "inotify_watch", "inotify_oneshot": "inotify_oneshot", "loader_claim": "inotify_oneshot", "short_views": "inotify_oneshot", "short_file_ops": "inotify_oneshot", "inotify_close": "inotify_close", "socket_pair": "socket_pair", "socket_names": "socket_names", "socket_shutdown": "socket_shutdown", "socket_messages": "socket_messages", "socket_options": "socket_options", "socket_stat": "socket_stat", "socket_vectors": "socket_vectors", "socket_batch": "socket_batch", "socket_open": "socket_open", "socket_bind": "socket_bind", "socket_listen": "socket_listen"}.get(profile)
            and ("block14_parser" in report["link"].get("exec_result", {})) == includes(profile, "block14")
            and ("block14_ownership" in report["link"].get("anon_stack", {})) == includes(profile, "block14")
            and ("block12_memory" in report["link"].get("capture_admit", {})) == includes(profile, "block_memory")
            and ("block14_pages" in report["link"].get("pages_loader", {})) == includes(profile, "block_pages")
            and ("graph_link" in report["link"]) == includes(profile, "socket_listen")
            and ("gate_link" in report["link"]) == includes(profile, "socket_bind")
            and ("kernel_link" in report["link"]) == includes(profile, "socket_open")
            and ("snapshot_copy" in report["link"].get("snapshot_import", {})) == includes(profile, "snapshot_copy")
            and ("snapshot_direct" in report["link"].get("snapshot_import", {})) == includes(profile, "snapshot_direct")
            and ("snapshot_start" in report["link"].get("snapshot_import", {})) == includes(profile, "snapshot_start")
            and ("block14_elf" in report["link"].get("exec_result", {})) == includes(profile, "block_elf")
            and ("block12_pmm" in report["link"].get("boot_resources", {})) == includes(profile, "block_pmm")
            and ("block12_claim" in report["link"].get("boot_resources", {})) == includes(profile, "block12")
            and ("block12_import" in report["link"].get("exec_result", {})) == includes(profile, "block12")
            and ("compact14_parser" in report["link"].get("exec_result", {})) == includes(profile, "parser")
            and ("compact14_ownership" in report["link"].get("anon_stack", {})) == includes(profile, "parser")
            and ("pipeline" in report["link"]) == (includes(profile, "pipeline") and not includes(profile, "flow"))
            and ("faultcall" in report["link"]) == includes(profile, "faultstop")
            and ("stack_argument_bytes" in report["link"].get("callback_frame", {})) == includes(profile, "ingress")
            and ("boot_tables" in report["link"]) == includes(profile, "tables")
            and ("boot_records" in report["link"]) == includes(profile, "records")
            and ("scan_sha256" in report["link"].get("anon_stack", {}).get("compact14_ownership", {})) == includes(profile, "spans")
            and ("compact_pmm" in report["link"]["boot_resources"]) == includes(profile, "pmm")
            and ("stop_vector" in report["link"]) == includes(profile, "stopvector")
            and ("action_register" in report["link"].get("callback_frame", {})) == includes(profile, "framepair")
            and ("direct_frame" in report["link"].get("callback_frame", {})) == includes(profile, "directframe")
            and ("tag_register" in report["link"].get("bootflow", {})) == includes(profile, "bootpair")
            and ("native_halt" in report["link"].get("callback_frame", {})) == includes(profile, "haltframe")
            and ("stop_transfer" in report["link"]) == includes(profile, "haltstop")
            and ("boot_transfer" in report["link"]) == includes(profile, "boottail")
            and ("callback_transfer" in report["link"]) == includes(profile, "frametail")
            and ("fault_gate" in report["link"]) == includes(profile, "faultgate")
            and ("direct_target" in report["link"].get("trap_stubs", {})) == (profile in ("trap_direct", "captureview") or includes(profile, "native_callback"))
            and ("resident_words" in report["link"].get("callback_frame", {})) == (profile == "captureview" or includes(profile, "native_callback"))
            and (report["link"].get("callback_frame", {}).get("assembly_jumps") == 0) == includes(profile, "native_callback")
            and (report["link"].get("bootflow", {}).get("long_mode_assembly_instructions") == 0) == includes(profile, "bootroot")
            and ("start32" in report["link"]) == includes(profile, "start32")
            and ("trapbank" in report["link"]) == includes(profile, "trapbank")
            and ("vfs_owner_edges" in report["link"]) == includes(profile, "event_counter")
            and ("bootdata" in report["link"]) == includes(profile, "bootdata")
            and ("native_constructors" in report["link"]) == includes(profile, "native_constructors")
            and (len(report["link"].get("vfs_owner_edges", {})) ==
                 (14 if includes(profile, "signalfd") else 6 if includes(profile, "event_pwait") else 2 if includes(profile, "event_counter") else 0))
            and ("resident_views" in report["link"].get("bootflow", {})) == includes(profile, "bootview")
            and ("entry_vectors" in report["link"]) == includes(profile, "framevector")
            and ("trap_stubs" in report["link"]) == includes(profile, "stubs")
            and ("vector_words" in report["link"].get("bootflow", {})) == includes(profile, "bootvector")
            and ("boot_arguments" in report["link"]) == includes(profile, "arguments")
            and ("initialized_bytes" in report["link"].get("early_start", {})) == includes(profile, "initialized")
            and ("bootflow" in report["link"]) == includes(profile, "flow")
            and ("compact12_claim" in report["link"]["boot_resources"]) == includes(profile, "claim")
            and ("compact12_import" in report["link"].get("exec_result", {})) == includes(profile, "claim")
            and ("early_start" in report["link"]) == includes(profile, "early")
            and ("compact_memory" in report["link"]["boot_resources"]) == includes(profile, "memory")
            and ("image_prepare" in report["link"]) == includes(profile, "image")
            and ("compact_fetch" in report["link"].get("exec_result", {})) == includes(profile, "fetch")
            and ("user_entry" in report["link"]) == includes(profile, "entry")
            and ("descriptor_admit" in report["link"]) == includes(profile, "admit")
            and ("prepare_user" in report["link"]) == includes(profile, "prepare")
            and ("observer_sha256" in report["link"].get("callback_frame", {})) == includes(profile, "observe")
            and ("callback_frame" in report["link"]) == includes(profile, "frame")
            and ("callback_exit" in report["link"]) == includes(profile, "callback")
            and ("process" in report["link"].get("file_operations", {})) == includes(profile, "process")
            and ("metadata" in report["link"].get("file_operations", {})) == includes(profile, "ofd")
            and ("fault_capture" in report["link"]) == includes(profile, "fault")
            and report["link"].get("timer_handoff", {}).get("launch", False) == includes(profile, "launch")
            and ("block_size" in report["link"].get("exec_result", {})) == includes(profile, "utimes")
            and report["link"].get("exec_result", {}).get("imports_vfs", False) == includes(profile, "request")
            and report["link"].get("exec_result", {}).get("initializes_request", False) == includes(profile, "request")
            and report["link"]["task_controls"].get("profile") == USER_COPY[profile],
            "different capture profile")
    with TemporaryDirectory() as temp:
        boots, queries = base.restore(raw, build, wrapper, Path(temp), families=combined, cases=cases, snapshots=includes(profile, "snapshot_copy"))
        process = subprocess.run([sys.executable, "-I", "-S", "-B", base.boot.__file__,
                                  "--build", build / "image", "--qemu", wrapper, "--output", boots,
                                  "--resource-refusals", "--replay"], stdout=subprocess.PIPE,
                                 check=True, timeout=120)
        init = strict_json(process.stdout)
        data = matrix.campaign(build, queries, wrapper, True, volume)
        tests = selected(report, queries / "nolibc", wrapper)
        if includes(profile, "loader"):
            io = selected(report, queries / "io", wrapper, True)
            tests["io"] = io
            tests["boots"] += io["boots"]
        require(init["image_sha256"] == data["image_sha256"] == image and
                init["qemu_sha256"] == data["qemu_sha256"] == base.matrix.hash_file(wrapper),
                "input identity")
        require(init["boots"] == 2*len(cases) and init["native_calls"] == traced and init["fresh_boots"] == 0
                and data["guest"]["boots"] == 2*len(families) and data["guest"]["syscalls"] == syscalls
                and data["host"]["total_frames"] == frames
                and sum(data["host"]["linux_checks"].values()) == checks,
                "incomplete campaigns")
    return dict(schema=f"heptakernel.disk-init-{profile}-{objects}.v1", full_linux_acceptance="HOLD",
                scope="PC and Q35 TCG with one BSP and bounded RAM files",
                observations=dict(sha256=digest(raw), file=base.CAPTURE, files=len(tuple(base.layout(combined, cases, snapshots=includes(profile, "snapshot_copy"))))),
                build_sha256=data["build_sha256"], qemu_sha256=data["qemu_sha256"], image_sha256=image,
                stack_proofs=report["link"]["stacks"], native_objects=report["link"]["native_objects"],
                assembly_calls=report["link"]["assembly_calls"], host=data["host"],
                boot=dict(boots=init["boots"], native_calls=init["native_calls"], cases=cases),
                programs=data["guest"], selected=tests)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--build", type=Path, required=True)
    p.add_argument("--qemu", type=Path, required=True)
    p.add_argument("--query-qemu", type=Path, help="original alternate path of the same query wrapper")
    p.add_argument("--pack", type=Path, nargs=3, metavar=("BOOT","QUERY","SELECTED"))
    p.add_argument("--profile", choices=tuple(EXPECTED), default="compat")
    p.add_argument("--linux-volume", type=Path, help="Linux comparison files, must support ZERO_RANGE for extended file profiles")
    p.add_argument("--io-dir", type=Path, help="extra --io nolibc observations for loader and pages packing")
    p.add_argument("--evidence", type=Path)
    args = p.parse_args()
    build, wrapper = args.build.resolve(strict=True), args.qemu.resolve(strict=True)
    if args.evidence is None:
        args.evidence = evidence_dir(args.profile)
        if not args.pack:
            # Linker and C compiler versions can change the host projection
            # and generated workload bytes even with identical kernel images.
            # A build-specific archive must pass all the same replay checks.
            variant = args.evidence / base.matrix.hash_file(build / "compat.json")
            if variant.is_dir():
                args.evidence = variant
    archive, summary = args.evidence / base.CAPTURE, args.evidence / "summary.json"
    require(bool(args.io_dir) == bool(args.pack and includes(args.profile, "loader")), "selected profile requires --io-dir")
    if args.pack:
        require(not args.evidence.exists(), "choose a fresh evidence directory")
        inputs = [item.resolve(strict=True) for item in args.pack]
        io_dir = args.io_dir.resolve(strict=True) if args.io_dir else None
        raw = capture(build, wrapper, *inputs, (args.query_qemu or wrapper).resolve(strict=True), args.profile, io_dir)
        report = verify(raw, build, wrapper, args.profile, args.linux_volume)
        original = strict_json((inputs[-1] / "report.json").read_bytes())
        require(original["kernel_sha256"] == report["image_sha256"] and
                all(original[k] == report["selected"][k] for k in ("cases","elf_sha256","upstream_sha256")),
                "selected report differs")
        if io_dir:
            source = strict_json((io_dir / "report.json").read_bytes())
            require(source["kernel_sha256"] == report["image_sha256"] and
                    all(source[k] == report["selected"]["io"][k] for k in ("cases","elf_sha256","upstream_sha256")),
                    "IO suite drift")
        args.evidence.mkdir(parents=True, exist_ok=False)
        archive.write_bytes(raw)
        summary.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    else:
        raw, saved = archive.read_bytes(), strict_json(summary.read_bytes())
        require(saved["observations"]["sha256"] == digest(raw), "archive digest")
        report = verify(raw, build, wrapper, args.profile, args.linux_volume)
        require(strict_json(json.dumps(report)) == saved, "campaign summary changed")
    total = sum(report[key]["boots"] for key in ("boot", "programs", "selected"))
    print(json.dumps(dict(replayed_boots=total, fresh_boots=0, image=report["image_sha256"],
                          observations=report["observations"], host=report["host"])))


if __name__ == "__main__":
    main()
