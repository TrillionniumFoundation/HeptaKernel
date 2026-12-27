# SPDX-License-Identifier: GPL-2.0-only
"""Cumulative regression entry points for images with mutable RAM files."""
import sys
from functools import partial
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import test_disk_init_access as access
import test_disk_init_file_modes as modes
import test_disk_init_openat2 as how
import test_disk_init_file_rename as rename
import test_disk_init_file_lifetime as lifetime
import test_disk_init_file_create as create
from build_disk_init_credential_queries import require

PROFILES = ("file-rename", "file-lifetime", "file-create", "statfs", "flock",
            "mknod", "memfd", "tmpfile", "linkat", "hardlinks", "utimes", "xattr", "xattrat",
            "ofd_locks", "posix_locks", "fcntl_owner", "file_status", "nonblock_open",
            "fd_queries", "ram_advice", "metadata_route", "memfd_shrink", "memfd_write", "memfd_grow",
            "memfd_exec", "open_status", "priorities", "scheduler_policy",
            "scheduler_attr", "scheduler_cpu", "thread_addresses", "futex_words",
            "futex_vector", "capabilities", "identity_controls", "chown", "child_processes", "process_vm", "process_ops", "rseq", "sigaltstack", "resident_pages", "madvise", "page_locks", "mempolicy", "mbind", "move_pages", "home_node", "migrate_pages", "kcmp", "memlock_limit", "lockall", "sysfs", "personality", "membarrier", "itimer", "accounting_ops", "cachestat", "file_attr", "file_attr_path", "listmount", "statmount", "listns", "file_handle", "ustat", "memory_seal", "task_policy", "private_resources", "mdwe", "semaphore", "semop", "sem_undo", "sem_metadata", "sem_info", "msg_queue", "msg_send", "msg_receive", "msg_info", "msg_copy", "msg_key", "shm_segment", "shm_info", "sem_key", "shm_lock", "posix_timer", "timer_disarm", "zero_sleep", "process_advice", "pidfd_signal", "queued_signals", "keep_caps", "event_counter", "event_vectors", "event_poll", "event_pwait", "event_oneshot", "event_edge", "event_pollfd", "timerfd", "signalfd", "event_select", "event_ops", "pipe_pair", "pipe_vectors", "pipe_splice", "pipe_vmsplice", "pipe_control", "inotify_init", "inotify_watch", "inotify_oneshot", "inotify_close", "socket_pair", "socket_names", "socket_shutdown", "socket_messages", "socket_options", "socket_stat", "socket_vectors", "socket_batch", "socket_open", "socket_bind", "socket_listen", "socket_accept", "socket_connect", "mq_open", "mq_attributes", "mq_transfer", "mq_notify", "mq_access", "mq_status", "pidfd_open", "pidfd_getfd", "root_open", "getdents", "directory_ops", "root_chdir", "proc_links", "anon_links", "ioctl_cloexec", "symlink", "inode_checks", "link_follow", "link_mutations", "open_tree", "open_tree_attr", "path_directory", "root_stat_at", "root_lookup", "root_mutations", "root_rename", "root_attributes", "root_xattr", "root_components", "root_access", "root_readonly", "fanotify_init", "fanotify_mark", "fanotify_links", "root_openat2", "rseq_v2", "ldt_read")


def workloads(profile="file-create"):
    stage = PROFILES.index(profile)
    result = {"directory-chmod": modes.directory_workload,
              "access": access.workload,
              "file-modes": modes.workload,
              "openat2": create.openat2_workload if stage >= 2 else how.workload,
              "file-rename": partial(rename.workload, replacement=stage >= 1)}
    if stage >= 1:
        result["file-lifetime"] = lifetime.workload
    if stage >= 2:
        result["file-create"] = create.workload
    if stage >= 3:
        import test_disk_init_statfs as statfs
        result["statfs"] = statfs.workload
    if stage >= 4:
        import test_disk_init_flock as flock
        result["flock"] = flock.workload
    if stage >= 5:
        import test_disk_init_mknod as nodes
        result["mknod"] = nodes.workload
    if stage >= 6:
        import test_disk_init_memfd as memfd
        result["memfd"] = partial(memfd.workload, shrink=stage >= 21)
    if stage >= 7:
        import test_disk_init_tmpfile as tmpfile
        result["tmpfile"] = tmpfile.workload
    if stage >= 8:
        import test_disk_init_linkat as linkat
        result["linkat"] = linkat.workload
    if stage >= 9:
        import test_disk_init_hardlinks as hardlinks
        result["hardlinks"] = hardlinks.workload
    if stage >= 10:
        import test_disk_init_utimes as utimes
        result["utimes"] = utimes.workload
    if stage >= 11:
        import test_disk_init_xattr as xattr
        result["xattr"] = xattr.workload
    if stage >= 12:
        import test_disk_init_xattrat as xattrat
        result["xattrat"] = xattrat.workload
    if stage >= 13:
        import test_disk_init_ofd_locks as ofd
        result["ofd_locks"] = ofd.workload
    if stage >= 14:
        import test_disk_init_posix_locks as posix
        result["posix_locks"] = posix.workload
    if stage >= 15:
        import test_disk_init_fcntl_owner as owner
        result["fcntl_owner"] = owner.workload
    if stage >= 16:
        import test_disk_init_file_status as status
        result["file_status"] = status.workload
    if stage >= 17:
        import test_disk_init_nonblock_open as nonblocking
        result["nonblock_open"] = nonblocking.workload
    if stage >= 18:
        import test_disk_init_fd_queries as query
        result["fd_queries"] = query.workload
    if stage >= 19:
        import test_disk_init_ram_advice as ram
        result["ram_advice"] = ram.workload
    if stage >= 21:
        import test_disk_init_memfd_shrink as shrink
        result["memfd_shrink"] = shrink.workload
    if stage >= 22:
        import test_disk_init_memfd_write as writes
        result["memfd_write"] = writes.workload
    if stage >= 23:
        import test_disk_init_memfd_grow as growth
        result["memfd_grow"] = growth.workload
    if stage >= 24:
        import test_disk_init_memfd_exec as execution
        result["memfd_exec"] = execution.workload
    if stage >= 25:
        import test_disk_init_open_status as flags
        result["open_status"] = flags.workload
    if stage >= 26:
        import test_disk_init_priorities as priorities
        result["priorities"] = priorities.workload
    if stage >= 27:
        import test_disk_init_scheduler_policy as scheduler
        result["scheduler_policy"] = scheduler.workload
    if stage >= 28:
        import test_disk_init_scheduler_attr as attr
        result["scheduler_attr"] = attr.workload
    if stage >= 29:
        import test_disk_init_scheduler_cpu as cpu
        result["scheduler_cpu"] = cpu.workload
    if stage >= 30:
        import test_disk_init_thread_addresses as addresses
        result["thread_addresses"] = addresses.workload
    if stage >= 31:
        import test_disk_init_futex_words as futex
        result["futex_words"] = futex.workload
    if stage >= 32:
        import test_disk_init_futex_vector as vectors
        result["futex_vector"] = vectors.workload
    if stage >= 33:
        import test_disk_init_capabilities as capabilities
        result["capabilities"] = capabilities.workload
    if stage >= 34:
        import test_disk_init_identity_controls as identity_controls
        result["identity_controls"] = identity_controls.workload
    if stage >= 35:
        import test_disk_init_chown as chown
        result["chown"] = chown.workload
    if stage >= 36:
        import test_disk_init_child_processes as child_processes
        result["child_processes"] = child_processes.workload
    if stage >= 37:
        import test_disk_init_process_vm as process_vm
        result["process_vm"] = process_vm.workload
    if stage >= 38:
        import test_disk_init_process_ops as process_ops
        result["process_ops"] = process_ops.workload
    if stage >= 39:
        import test_disk_init_rseq as rseq
        result["rseq"] = partial(rseq.workload, extended=stage >= 159)
    if stage >= 40:
        import test_disk_init_sigaltstack as sigaltstack
        result["sigaltstack"] = sigaltstack.workload
    if stage >= 41:
        import test_disk_init_resident_pages as resident_pages
        result["resident_pages"] = resident_pages.workload
    if stage >= 42:
        import test_disk_init_madvise as madvise
        result["madvise"] = madvise.workload
    if stage >= 43:
        import test_disk_init_page_locks as page_locks
        result["page_locks"] = page_locks.workload
    if stage >= 44:
        import test_disk_init_mempolicy as mempolicy
        result["mempolicy"] = mempolicy.workload
    if stage >= 45:
        import test_disk_init_mbind as mbind
        result["mbind"] = mbind.workload
    if stage >= 46:
        import test_disk_init_move_pages as move_pages
        result["move_pages"] = move_pages.workload
    if stage >= 47:
        import test_disk_init_home_node as home_node
        result["home_node"] = home_node.workload
    if stage >= 48:
        import test_disk_init_migrate_pages as migrate_pages
        result["migrate_pages"] = migrate_pages.workload
    if stage >= 49:
        import test_disk_init_kcmp as kcmp
        result["kcmp"] = kcmp.workload
    if stage >= 50:
        import test_disk_init_memlock_limit as memlock_limit
        result["memlock_limit"] = memlock_limit.workload
    if stage >= 51:
        import test_disk_init_lockall as lockall
        result["lockall"] = lockall.workload
    if stage >= 52:
        import test_disk_init_sysfs as sysfs
        result["sysfs"] = sysfs.workload
    if stage >= 53:
        import test_disk_init_personality as personality
        result["personality"] = personality.workload
    if stage >= 54:
        import test_disk_init_membarrier as membarrier
        result["membarrier"] = membarrier.workload
    if stage >= 55:
        import test_disk_init_itimer as itimer
        result["itimer"] = itimer.workload
    if stage >= 56:
        import test_disk_init_accounting_ops as accounting_ops
        result["accounting_ops"] = accounting_ops.workload
    if stage >= 57:
        import test_disk_init_cachestat as cachestat
        result["cachestat"] = cachestat.workload
    if stage >= 58:
        import test_disk_init_file_attr as file_attr
        result["file_attr"] = file_attr.workload
    if stage >= 59:
        import test_disk_init_file_attr_path as file_attr_path
        result["file_attr_path"] = file_attr_path.workload
    if stage >= 60:
        import test_disk_init_listmount as listmount
        result["listmount"] = listmount.workload
    if stage >= 61:
        import test_disk_init_statmount as statmount
        result["statmount"] = partial(statmount.workload, mount_ns=8 if stage >= 62 else 1)
    if stage >= 62:
        import test_disk_init_listns as listns
        result["listns"] = listns.workload
    if stage >= 63:
        import test_disk_init_file_handle as file_handle
        result["file_handle"] = file_handle.workload
    if stage >= 64:
        import test_disk_init_ustat as ustat
        result["ustat"] = ustat.workload
    if stage >= 65:
        import test_disk_init_memory_seal as memory_seal
        result["memory_seal"] = memory_seal.workload
    if stage >= 66:
        import test_disk_init_task_policy as task_policy
        result["task_policy"] = task_policy.workload
    if stage >= 67:
        import test_disk_init_private_resources as private_resources
        result["private_resources"] = private_resources.workload
    if stage >= 68:
        import test_disk_init_mdwe as mdwe
        result["mdwe"] = mdwe.workload
    if stage >= 69:
        import test_disk_init_semaphore as semaphore
        result["semaphore"] = semaphore.workload
    if stage >= 70:
        import test_disk_init_semop as semop
        result["semop"] = partial(semop.workload, with_undo=stage >= 71)
    if stage >= 71:
        import test_disk_init_sem_undo as sem_undo
        result["sem_undo"] = sem_undo.workload
    if stage >= 72:
        import test_disk_init_sem_metadata as sem_metadata
        result["sem_metadata"] = sem_metadata.workload
    if stage >= 73:
        import test_disk_init_sem_info as sem_info
        result["sem_info"] = sem_info.workload
    if stage >= 74:
        import test_disk_init_msg_queue as msg_queue
        result["msg_queue"] = msg_queue.workload
    if stage >= 75:
        import test_disk_init_msg_send as msg_send
        result["msg_send"] = msg_send.workload
    if stage >= 76:
        import test_disk_init_msg_receive as msg_receive
        result["msg_receive"] = msg_receive.workload
    if stage >= 77:
        import test_disk_init_msg_info as msg_info
        result["msg_info"] = msg_info.workload
    if stage >= 78:
        import test_disk_init_msg_copy as msg_copy
        result["msg_copy"] = msg_copy.workload
    if stage >= 79:
        import test_disk_init_msg_key as msg_key
        result["msg_key"] = msg_key.workload
    if stage >= 80:
        import test_disk_init_shm_segment as shm_segment
        result["shm_segment"] = shm_segment.workload
    if stage >= 81:
        import test_disk_init_shm_info as shm_info
        result["shm_info"] = shm_info.workload
    if stage >= 82:
        import test_disk_init_sem_key as sem_key
        result["sem_key"] = sem_key.workload
    if stage >= 83:
        import test_disk_init_shm_lock as shm_lock
        result["shm_lock"] = shm_lock.workload
    if stage >= 84:
        import test_disk_init_posix_timer as posix_timer
        result["posix_timer"] = posix_timer.workload
    if stage >= 85:
        import test_disk_init_timer_disarm as timer_disarm
        result["timer_disarm"] = timer_disarm.workload
    if stage >= 86:
        import test_disk_init_zero_sleep as zero_sleep
        result["zero_sleep"] = zero_sleep.workload
    if stage >= 87:
        import test_disk_init_process_advice as process_advice
        result["process_advice"] = process_advice.workload
    if stage >= 88:
        import test_disk_init_pidfd_signal as pidfd_signal
        result["pidfd_signal"] = pidfd_signal.workload
    if stage >= 89:
        import test_disk_init_queued_signals as queued_signals
        result["queued_signals"] = queued_signals.workload
    if stage >= 90:
        import test_disk_init_keep_caps as keep_caps
        result["keep_caps"] = keep_caps.workload
    if stage >= 91:
        import test_disk_init_event_counter as event_counter
        result["event_counter"] = event_counter.workload
    if stage >= 92:
        import test_disk_init_event_vectors as event_vectors
        result["event_vectors"] = event_vectors.workload
    if stage >= 93:
        import test_disk_init_event_poll as event_poll
        result["event_poll"] = event_poll.workload
    if stage >= 94:
        import test_disk_init_event_pwait as event_pwait
        result["event_pwait"] = event_pwait.workload
    if stage >= 95:
        import test_disk_init_event_oneshot as event_oneshot
        result["event_oneshot"] = event_oneshot.workload
    if stage >= 96:
        import test_disk_init_event_edge as event_edge
        result["event_edge"] = event_edge.workload
    if stage >= 97:
        import test_disk_init_event_pollfd as event_pollfd
        result["event_pollfd"] = event_pollfd.workload
    if stage >= 98:
        import test_disk_init_timerfd as timerfd
        result["timerfd"] = timerfd.workload
    if stage >= 99:
        import test_disk_init_signalfd as signalfd
        result["signalfd"] = signalfd.workload
    if stage >= 100:
        import test_disk_init_event_select as event_select
        result["event_select"] = event_select.workload
    if stage >= 101:
        import test_disk_init_event_ops as event_ops
        result["event_ops"] = event_ops.workload
    if stage >= 102:
        import test_disk_init_pipe_pair as pipe_pair
        result["pipe_pair"] = pipe_pair.workload
    if stage >= 103:
        import test_disk_init_pipe_vectors as pipe_vectors
        result["pipe_vectors"] = pipe_vectors.workload
    if stage >= 104:
        import test_disk_init_pipe_splice as pipe_splice
        result["pipe_splice"] = pipe_splice.workload
    if stage >= 105:
        import test_disk_init_pipe_vmsplice as pipe_vmsplice
        result["pipe_vmsplice"] = pipe_vmsplice.workload
    if stage >= 106:
        import test_disk_init_pipe_control as pipe_control
        result["pipe_control"] = pipe_control.workload
    if stage >= 107:
        import test_disk_init_inotify_init as inotify_init
        result["inotify_init"] = inotify_init.workload
    if stage >= 108:
        import test_disk_init_inotify_watch as inotify_watch
        result["inotify_watch"] = inotify_watch.workload
    if stage >= 109:
        import test_disk_init_inotify_oneshot as inotify_oneshot
        result["inotify_oneshot"] = inotify_oneshot.workload
    if stage >= 110:
        import test_disk_init_inotify_close as inotify_close
        result["inotify_close"] = inotify_close.workload
    if stage >= 111:
        import test_disk_init_socket_pair as socket_pair
        result["socket_pair"] = socket_pair.workload
    if stage >= 112:
        import test_disk_init_socket_names as socket_names
        result["socket_names"] = socket_names.workload
    if stage >= 113:
        import test_disk_init_socket_shutdown as socket_shutdown
        result["socket_shutdown"] = socket_shutdown.workload
    if stage >= 114:
        import test_disk_init_socket_messages as socket_messages
        result["socket_messages"] = socket_messages.workload
    if stage >= 115:
        import test_disk_init_socket_options as socket_options
        result["socket_options"] = socket_options.workload
    if stage >= 116:
        import test_disk_init_socket_stat as socket_stat
        result["socket_stat"] = socket_stat.workload
    if stage >= 117:
        import test_disk_init_socket_vectors as socket_vectors
        result["socket_vectors"] = socket_vectors.workload
    if stage >= 118:
        import test_disk_init_socket_batch as socket_batch
        result["socket_batch"] = socket_batch.workload
    if stage >= 119:
        import test_disk_init_socket_open as socket_open
        result["socket_open"] = socket_open.workload
    if stage >= 120:
        import test_disk_init_socket_bind as socket_bind
        result["socket_bind"] = socket_bind.workload
    if stage >= 121:
        import test_disk_init_socket_listen as socket_listen
        result["socket_listen"] = socket_listen.workload
    if stage >= 122:
        import test_disk_init_socket_accept as socket_accept
        result["socket_accept"] = socket_accept.workload
    if stage >= 123:
        import test_disk_init_socket_connect as socket_connect
        result["socket_connect"] = socket_connect.workload
    if stage >= 124:
        import test_disk_init_mq_open as mq_open
        result["mq_open"] = mq_open.workload
    if stage >= 125:
        import test_disk_init_mq_attributes as mq_attributes
        result["mq_attributes"] = mq_attributes.workload
    if stage >= 126:
        import test_disk_init_mq_transfer as mq_transfer
        result["mq_transfer"] = mq_transfer.workload
    if stage >= 127:
        import test_disk_init_mq_notify as mq_notify
        result["mq_notify"] = mq_notify.workload
    if stage >= 128:
        import test_disk_init_mq_access as mq_access
        result["mq_access"] = mq_access.workload
    if stage >= 129:
        import test_disk_init_mq_status as mq_status
        result["mq_status"] = mq_status.workload
    if stage >= 130:
        import test_disk_init_pidfd_open as pidfd_open
        result["pidfd_open"] = pidfd_open.workload
    if stage >= 131:
        import test_disk_init_pidfd_getfd as pidfd_getfd
        result["pidfd_getfd"] = pidfd_getfd.workload
    if stage >= 132:
        import test_disk_init_root_open as root_open
        result["root_open"] = root_open.workload
    if stage >= 133:
        import test_disk_init_getdents as getdents
        result["getdents"] = getdents.workload
    if stage >= 134:
        import test_disk_init_directory_ops as directory_ops
        result["directory_ops"] = directory_ops.workload
    if stage >= 135:
        import test_disk_init_root_chdir as root_chdir
        result["root_chdir"] = root_chdir.workload
    if stage >= 136:
        import test_disk_init_proc_links as proc_links
        result["proc_links"] = proc_links.workload
    if stage >= 137:
        import test_disk_init_anon_links as anon_links
        result["anon_links"] = anon_links.workload
    if stage >= 138:
        import test_disk_init_ioctl_cloexec as ioctl_cloexec
        result["ioctl_cloexec"] = ioctl_cloexec.workload
    if stage >= 139:
        import test_disk_init_symlink as symlink
        result["symlink"] = symlink.workload
    if stage >= 140:
        import test_disk_init_inode_checks as inode_checks
        result["inode_checks"] = inode_checks.workload
    if stage >= 141:
        import test_disk_init_link_follow as link_follow
        result["link_follow"] = link_follow.workload
    if stage >= 142:
        import test_disk_init_link_mutations as link_mutations
        result["link_mutations"] = link_mutations.workload
    if stage >= 143:
        import test_disk_init_open_tree as open_tree
        result["open_tree"] = open_tree.workload
    if stage >= 144:
        import test_disk_init_open_tree_attr as open_tree_attr
        result["open_tree_attr"] = open_tree_attr.workload
    if stage >= 145:
        import test_disk_init_path_directory as path_directory
        result["path_directory"] = path_directory.workload
    if stage >= 146:
        import test_disk_init_root_stat_at as root_stat_at
        result["root_stat_at"] = root_stat_at.workload
    if stage >= 147:
        import test_disk_init_root_lookup as root_lookup
        result["root_lookup"] = root_lookup.workload
    if stage >= 148:
        import test_disk_init_root_mutations as root_mutations
        result["root_mutations"] = root_mutations.workload
    if stage >= 149:
        import test_disk_init_root_rename as root_rename
        result["root_rename"] = root_rename.workload
    if stage >= 150:
        import test_disk_init_root_attributes as root_attributes
        result["root_attributes"] = root_attributes.workload
    if stage >= 151:
        import test_disk_init_root_xattr as root_xattr
        result["root_xattr"] = root_xattr.workload
    if stage >= 152:
        import test_disk_init_root_components as root_components
        result["root_components"] = root_components.workload
    if stage >= 153:
        import test_disk_init_root_access as root_access
        result["root_access"] = root_access.workload
    if stage >= 154:
        import test_disk_init_root_readonly as root_readonly
        result["root_readonly"] = root_readonly.workload
    if stage >= 155:
        import test_disk_init_fanotify_init as fanotify_init
        result["fanotify_init"] = fanotify_init.workload
    if stage >= 156:
        import test_disk_init_fanotify_mark as fanotify_mark
        result["fanotify_mark"] = fanotify_mark.workload
    if stage >= 157:
        import test_disk_init_fanotify_links as fanotify_links
        result["fanotify_links"] = fanotify_links.workload
    if stage >= 158:
        import test_disk_init_root_openat2 as root_openat2
        result["root_openat2"] = root_openat2.workload
    if stage >= 159:
        import test_disk_init_rseq_v2 as rseq_v2
        result["rseq_v2"] = rseq_v2.workload
    if stage >= 160:
        import test_disk_init_ldt_read as ldt_read
        result["ldt_read"] = ldt_read.workload
    return result


def host_checks(library, profile="file-create"):
    stage = PROFILES.index(profile)
    import test_disk_init_memfd as memfd
    with access.root_components(stage >= 153), create.creation_markers(
            stage >= 18), memfd.shrink_expectations(
            stage >= 21, grow=stage >= 23, exec_seal=stage >= 24):
        return _host_checks(library, stage)


def _host_checks(library, stage):
    prior = how.host_checks(library, files=True, creation=stage >= 2, tmpfile=stage >= 7,
                            nonblock=stage >= 17, nofollow=stage >= 25, root_how=stage >= 158)
    # The newer campaigns already exercise named creation and flock.
    # Reuse their observations when constructing the cumulative result.
    nodes = anon = temporary = published = aliases = None
    if stage >= 9:
        import test_disk_init_hardlinks as hardlinks
        aliases = hardlinks.host_checks(library)
        published = aliases["retained"]
    elif stage >= 8:
        import test_disk_init_linkat as linkat
        published = linkat.host_checks(library)
    if published:
        temporary = published["retained"]
    elif stage >= 7:
        import test_disk_init_tmpfile as tmpfile
        temporary = tmpfile.host_checks(library)
    if temporary:
        anon = temporary["retained"]
    elif stage >= 6:
        import test_disk_init_memfd as memfd
        anon = memfd.host_checks(library)
    if anon:
        nodes = anon["mknod"]
    elif stage >= 5:
        import test_disk_init_mknod as mknod
        nodes = mknod.host_checks(library)
    changed = rename.host_checks(library, replacement=stage >= 1)
    require(changed["directory_cases"] == 250, "directory rename matrix")
    nested = dict(frames=changed["frames"], retained=prior)
    if stage >= 1:
        latest = nodes["retained"] if nodes else (
            create.host_checks(library) if stage >= 2 else lifetime.host_checks(library))
        unlinked = latest["retained"] if stage >= 2 else latest
        require(unlinked["retained"] == changed["retained"], "directory controls diverged")
        unlinked["retained"] = nested
        nested = latest
    if stage >= 3:
        import test_disk_init_statfs as statfs
        latest = statfs.host_checks(library)
        latest["retained"] = nested
        nested = latest
    if stage >= 4:
        import test_disk_init_flock as flock
        latest = anon["flock"] if anon else flock.host_checks(library)
        latest["retained"] = nested
        nested = latest
    for observation in (nodes, anon, temporary, published, aliases):
        if observation:
            nested = dict(frames=observation["frames"], retained=nested)
    if stage >= 10:
        import test_disk_init_utimes as utimes
        nested = dict(frames=utimes.host_checks(library)["frames"], retained=nested)
    if stage >= 11:
        import test_disk_init_xattr as xattr
        nested = dict(frames=xattr.host_checks(library)["frames"], retained=nested)
    if stage >= 12:
        import test_disk_init_xattrat as xattrat
        nested = dict(frames=xattrat.host_checks(library)["frames"], retained=nested)
    if stage >= 13:
        import test_disk_init_ofd_locks as ofd
        nested = dict(frames=ofd.host_checks(library)["frames"], retained=nested)
    if stage >= 14:
        import test_disk_init_posix_locks as posix
        nested = dict(frames=posix.host_checks(library)["frames"], retained=nested)
    if stage >= 15:
        import test_disk_init_fcntl_owner as owner
        nested = dict(frames=owner.host_checks(library)["frames"], retained=nested)
    if stage >= 16:
        import test_disk_init_file_status as status
        nested = dict(frames=status.host_checks(library)["frames"], retained=nested)
    if stage >= 17:
        import test_disk_init_nonblock_open as nonblocking
        nested = dict(frames=nonblocking.host_checks(library)["frames"], retained=nested)
    if stage >= 18:
        import test_disk_init_fd_queries as query
        nested = dict(frames=query.host_checks(library)["frames"], retained=nested)
    if stage >= 19:
        import test_disk_init_ram_advice as ram
        nested = dict(frames=ram.host_checks(library)["frames"], retained=nested)
    if stage >= 21:
        import test_disk_init_memfd_shrink as shrink
        resize = shrink.host_checks(library, grow=stage >= 23, exec_seal=stage >= 24)
        nested = dict(frames=resize["frames"], retained=nested)
    if stage >= 22:
        import test_disk_init_memfd_write as writes
        nested = dict(frames=writes.host_checks(library)["frames"], retained=nested)
    if stage >= 23:
        import test_disk_init_memfd_grow as growth
        nested = dict(frames=growth.host_checks(library)["frames"], retained=nested)
    if stage >= 24:
        import test_disk_init_memfd_exec as execution
        nested = dict(frames=execution.host_checks(library)["frames"], retained=nested)
    if stage >= 25:
        import test_disk_init_open_status as flags
        nested = dict(frames=flags.host_checks(library)["frames"], retained=nested)
    if stage >= 26:
        import test_disk_init_priorities as priorities
        nested = dict(frames=priorities.host_checks(library)["frames"], retained=nested)
    if stage >= 27:
        import test_disk_init_scheduler_policy as scheduler
        nested = dict(frames=scheduler.host_checks(library)["frames"], retained=nested)
    if stage >= 28:
        import test_disk_init_scheduler_attr as attr
        nested = dict(frames=attr.host_checks(library)["frames"], retained=nested)
    if stage >= 29:
        import test_disk_init_scheduler_cpu as cpu
        nested = dict(frames=cpu.host_checks(library)["frames"], retained=nested)
    if stage >= 30:
        import test_disk_init_thread_addresses as addresses
        nested = dict(frames=addresses.host_checks(library)["frames"], retained=nested)
    if stage >= 31:
        import test_disk_init_futex_words as futex
        nested = dict(frames=futex.host_checks(library)["frames"], retained=nested)
    if stage >= 32:
        import test_disk_init_futex_vector as vectors
        nested = dict(frames=vectors.host_checks(library)["frames"], retained=nested)
    if stage >= 33:
        import test_disk_init_capabilities as capabilities
        nested = dict(frames=capabilities.host_checks(library)["frames"], retained=nested)
    if stage >= 34:
        import test_disk_init_identity_controls as identity_controls
        nested = dict(frames=identity_controls.host_checks(library)["frames"], retained=nested)
    if stage >= 35:
        import test_disk_init_chown as chown
        nested = dict(frames=chown.host_checks(library)["frames"], retained=nested)
    if stage >= 36:
        import test_disk_init_child_processes as child_processes
        nested = dict(frames=child_processes.host_checks(library)["frames"], retained=nested)
    if stage >= 37:
        import test_disk_init_process_vm as process_vm
        nested = dict(frames=process_vm.host_checks(library)["frames"], retained=nested)
    if stage >= 38:
        import test_disk_init_process_ops as process_ops
        nested = dict(frames=process_ops.host_checks(library)["frames"], retained=nested)
    if stage >= 39:
        import test_disk_init_rseq as rseq
        nested = dict(frames=rseq.host_checks(library, extended=stage >= 159)["frames"], retained=nested)
    if stage >= 40:
        import test_disk_init_sigaltstack as sigaltstack
        nested = dict(frames=sigaltstack.host_checks(library)["frames"], retained=nested)
    if stage >= 41:
        import test_disk_init_resident_pages as resident_pages
        nested = dict(frames=resident_pages.host_checks(library)["frames"], retained=nested)
    if stage >= 42:
        import test_disk_init_madvise as madvise
        nested = dict(frames=madvise.host_checks(library)["frames"], retained=nested)
    if stage >= 43:
        import test_disk_init_page_locks as page_locks
        nested = dict(frames=page_locks.host_checks(library)["frames"], retained=nested)
    if stage >= 44:
        import test_disk_init_mempolicy as mempolicy
        nested = dict(frames=mempolicy.host_checks(library)["frames"], retained=nested)
    if stage >= 45:
        import test_disk_init_mbind as mbind
        nested = dict(frames=mbind.host_checks(library)["frames"], retained=nested)
    if stage >= 46:
        import test_disk_init_move_pages as move_pages
        nested = dict(frames=move_pages.host_checks(library)["frames"], retained=nested)
    if stage >= 47:
        import test_disk_init_home_node as home_node
        nested = dict(frames=home_node.host_checks(library)["frames"], retained=nested)
    if stage >= 48:
        import test_disk_init_migrate_pages as migrate_pages
        nested = dict(frames=migrate_pages.host_checks(library)["frames"], retained=nested)
    if stage >= 49:
        import test_disk_init_kcmp as kcmp
        nested = dict(frames=kcmp.host_checks(library)["frames"], retained=nested)
    if stage >= 50:
        import test_disk_init_memlock_limit as memlock_limit
        nested = dict(frames=memlock_limit.host_checks(library)["frames"], retained=nested)
    if stage >= 51:
        import test_disk_init_lockall as lockall
        nested = dict(frames=lockall.host_checks(library)["frames"], retained=nested)
    if stage >= 52:
        import test_disk_init_sysfs as sysfs
        nested = dict(frames=sysfs.host_checks(library)["frames"], retained=nested)
    if stage >= 53:
        import test_disk_init_personality as personality
        nested = dict(frames=personality.host_checks(library)["frames"], retained=nested)
    if stage >= 54:
        import test_disk_init_membarrier as membarrier
        nested = dict(frames=membarrier.host_checks(library)["frames"], retained=nested)
    if stage >= 55:
        import test_disk_init_itimer as itimer
        nested = dict(frames=itimer.host_checks(library)["frames"], retained=nested)
    if stage >= 56:
        import test_disk_init_accounting_ops as accounting_ops
        nested = dict(frames=accounting_ops.host_checks(library)["frames"], retained=nested)
    if stage >= 57:
        import test_disk_init_cachestat as cachestat
        nested = dict(frames=cachestat.host_checks(library)["frames"], retained=nested)
    if stage >= 58:
        import test_disk_init_file_attr as file_attr
        nested = dict(frames=file_attr.host_checks(library)["frames"], retained=nested)
    if stage >= 59:
        import test_disk_init_file_attr_path as file_attr_path
        nested = dict(frames=file_attr_path.host_checks(library)["frames"], retained=nested)
    if stage >= 60:
        import test_disk_init_listmount as listmount
        nested = dict(frames=listmount.host_checks(library, mount_ns=8 if stage >= 62 else 1)["frames"], retained=nested)
    if stage >= 61:
        import test_disk_init_statmount as statmount
        nested = dict(frames=statmount.host_checks(library, mount_ns=8 if stage >= 62 else 1)["frames"], retained=nested)
    if stage >= 62:
        import test_disk_init_listns as listns
        nested = dict(frames=listns.host_checks(library)["frames"], retained=nested)
    if stage >= 63:
        import test_disk_init_file_handle as file_handle
        nested = dict(frames=file_handle.host_checks(library)["frames"], retained=nested)
    if stage >= 64:
        import test_disk_init_ustat as ustat
        nested = dict(frames=ustat.host_checks(library)["frames"], retained=nested)
    if stage >= 65:
        import test_disk_init_memory_seal as memory_seal
        nested = dict(frames=memory_seal.host_checks(library)["frames"], retained=nested)
    if stage >= 66:
        import test_disk_init_task_policy as task_policy
        nested = dict(frames=task_policy.host_checks(library)["frames"], retained=nested)
    if stage >= 67:
        import test_disk_init_private_resources as private_resources
        nested = dict(frames=private_resources.host_checks(library)["frames"], retained=nested)
    if stage >= 68:
        import test_disk_init_mdwe as mdwe
        nested = dict(frames=mdwe.host_checks(library)["frames"], retained=nested)
    if stage >= 69:
        import test_disk_init_semaphore as semaphore
        metadata = None
        if stage >= 73:
            import test_disk_init_sem_info as metadata
        elif stage >= 72:
            import test_disk_init_sem_metadata as metadata
        key_lookup = None
        if stage >= 82:
            import test_disk_init_sem_key as sem_key
            key_lookup = sem_key.lookup
        host = semaphore.host_checks(library, metadata=metadata, lookup=key_lookup)
        nested = dict(frames=host["frames"], retained=nested)
    if stage >= 70:
        import test_disk_init_semop as semop
        adjustment = None
        if stage >= 71:
            import test_disk_init_sem_undo as sem_undo
            adjustment = sem_undo.apply
        nested = dict(frames=semop.host_checks(library, adjustment=adjustment)["frames"], retained=nested)
    if stage >= 71:
        import test_disk_init_sem_undo as sem_undo
        nested = dict(frames=sem_undo.host_checks(library)["frames"], retained=nested)
    if stage >= 72:
        import test_disk_init_sem_metadata as sem_metadata
        nested = dict(frames=sem_metadata.host_checks(library)["frames"], retained=nested)
    if stage >= 73:
        import test_disk_init_sem_info as sem_info
        nested = dict(frames=sem_info.host_checks(library)["frames"], retained=nested)
    if stage >= 74:
        import test_disk_init_msg_queue as msg_queue
        lookup = None
        if stage >= 79:
            import test_disk_init_msg_key as msg_key
            lookup = msg_key.lookup
        nested = dict(frames=msg_queue.host_checks(library, lookup=lookup)["frames"], retained=nested)
    if stage >= 75:
        import test_disk_init_msg_send as msg_send
        nested = dict(frames=msg_send.host_checks(library)["frames"], retained=nested)
    if stage >= 76:
        import test_disk_init_msg_receive as msg_receive
        nested = dict(frames=msg_receive.host_checks(library)["frames"], retained=nested)
    if stage >= 77:
        import test_disk_init_msg_info as msg_info
        nested = dict(frames=msg_info.host_checks(library)["frames"], retained=nested)
    if stage >= 78:
        import test_disk_init_msg_copy as msg_copy
        nested = dict(frames=msg_copy.host_checks(library)["frames"], retained=nested)
    if stage >= 79:
        import test_disk_init_msg_key as msg_key
        nested = dict(frames=msg_key.host_checks(library)["frames"], retained=nested)
    if stage >= 80:
        import test_disk_init_shm_segment as shm_segment
        nested = dict(frames=shm_segment.host_checks(library)["frames"], retained=nested)
    if stage >= 81:
        import test_disk_init_shm_info as shm_info
        nested = dict(frames=shm_info.host_checks(library)["frames"], retained=nested)
    if stage >= 82:
        import test_disk_init_sem_key as sem_key
        nested = dict(frames=sem_key.host_checks(library)["frames"], retained=nested)
    if stage >= 83:
        import test_disk_init_shm_lock as shm_lock
        nested = dict(frames=shm_lock.host_checks(library)["frames"], retained=nested)
    if stage >= 84:
        import test_disk_init_posix_timer as posix_timer
        nested = dict(frames=posix_timer.host_checks(library)["frames"], retained=nested)
    if stage >= 85:
        import test_disk_init_timer_disarm as timer_disarm
        nested = dict(frames=timer_disarm.host_checks(library)["frames"], retained=nested)
    if stage >= 86:
        import test_disk_init_zero_sleep as zero_sleep
        nested = dict(frames=zero_sleep.host_checks(library)["frames"], retained=nested)
    if stage >= 87:
        import test_disk_init_process_advice as process_advice
        nested = dict(frames=process_advice.host_checks(library)["frames"], retained=nested)
    if stage >= 88:
        import test_disk_init_pidfd_signal as pidfd_signal
        nested = dict(frames=pidfd_signal.host_checks(library)["frames"], retained=nested)
    if stage >= 89:
        import test_disk_init_queued_signals as queued_signals
        nested = dict(frames=queued_signals.host_checks(library)["frames"], retained=nested)
    if stage >= 90:
        import test_disk_init_keep_caps as keep_caps
        nested = dict(frames=keep_caps.host_checks(library)["frames"], retained=nested)
    if stage >= 91:
        import test_disk_init_event_counter as event_counter
        nested = dict(frames=event_counter.host_checks(library)["frames"], retained=nested)
    if stage >= 92:
        import test_disk_init_event_vectors as event_vectors
        nested = dict(frames=event_vectors.host_checks(library)["frames"], retained=nested)
    if stage >= 93:
        import test_disk_init_event_poll as event_poll
        nested = dict(frames=event_poll.host_checks(library)["frames"], retained=nested)
    if stage >= 94:
        import test_disk_init_event_pwait as event_pwait
        nested = dict(frames=event_pwait.host_checks(library)["frames"], retained=nested)
    if stage >= 95:
        import test_disk_init_event_oneshot as event_oneshot
        nested = dict(frames=event_oneshot.host_checks(library)["frames"], retained=nested)
    if stage >= 96:
        import test_disk_init_event_edge as event_edge
        nested = dict(frames=event_edge.host_checks(library)["frames"], retained=nested)
    if stage >= 97:
        import test_disk_init_event_pollfd as event_pollfd
        nested = dict(frames=event_pollfd.host_checks(library)["frames"], retained=nested)
    if stage >= 98:
        import test_disk_init_timerfd as timerfd
        nested = dict(frames=timerfd.host_checks(library)["frames"], retained=nested)
    if stage >= 99:
        import test_disk_init_signalfd as signalfd
        nested = dict(frames=signalfd.host_checks(library)["frames"], retained=nested)
    if stage >= 100:
        import test_disk_init_event_select as event_select
        nested = dict(frames=event_select.host_checks(library)["frames"], retained=nested)
    if stage >= 101:
        import test_disk_init_event_ops as event_ops
        nested = dict(frames=event_ops.host_checks(library)["frames"], retained=nested)
    if stage >= 102:
        import test_disk_init_pipe_pair as pipe_pair
        nested = dict(frames=pipe_pair.host_checks(library)["frames"], retained=nested)
    if stage >= 103:
        import test_disk_init_pipe_vectors as pipe_vectors
        nested = dict(frames=pipe_vectors.host_checks(library)["frames"], retained=nested)
    if stage >= 104:
        import test_disk_init_pipe_splice as pipe_splice
        nested = dict(frames=pipe_splice.host_checks(library)["frames"], retained=nested)
    if stage >= 105:
        import test_disk_init_pipe_vmsplice as pipe_vmsplice
        nested = dict(frames=pipe_vmsplice.host_checks(library)["frames"], retained=nested)
    if stage >= 106:
        import test_disk_init_pipe_control as pipe_control
        nested = dict(frames=pipe_control.host_checks(library)["frames"], retained=nested)
    if stage >= 107:
        import test_disk_init_inotify_init as inotify_init
        nested = dict(frames=inotify_init.host_checks(library)["frames"], retained=nested)
    if stage >= 108:
        import test_disk_init_inotify_watch as inotify_watch
        nested = dict(frames=inotify_watch.host_checks(library)["frames"], retained=nested)
    if stage >= 109:
        import test_disk_init_inotify_oneshot as inotify_oneshot
        nested = dict(frames=inotify_oneshot.host_checks(library)["frames"], retained=nested)
    if stage >= 110:
        import test_disk_init_inotify_close as inotify_close
        nested = dict(frames=inotify_close.host_checks(library)["frames"], retained=nested)
    if stage >= 111:
        import test_disk_init_socket_pair as socket_pair
        nested = dict(frames=socket_pair.host_checks(library)["frames"], retained=nested)
    if stage >= 112:
        import test_disk_init_socket_names as socket_names
        nested = dict(frames=socket_names.host_checks(library)["frames"], retained=nested)
    if stage >= 113:
        import test_disk_init_socket_shutdown as socket_shutdown
        nested = dict(frames=socket_shutdown.host_checks(library)["frames"], retained=nested)
    if stage >= 114:
        import test_disk_init_socket_messages as socket_messages
        nested = dict(frames=socket_messages.host_checks(library)["frames"], retained=nested)
    if stage >= 115:
        import test_disk_init_socket_options as socket_options
        nested = dict(frames=socket_options.host_checks(library)["frames"], retained=nested)
    if stage >= 116:
        import test_disk_init_socket_stat as socket_stat
        nested = dict(frames=socket_stat.host_checks(library)["frames"], retained=nested)
    if stage >= 117:
        import test_disk_init_socket_vectors as socket_vectors
        nested = dict(frames=socket_vectors.host_checks(library)["frames"], retained=nested)
    if stage >= 118:
        import test_disk_init_socket_batch as socket_batch
        nested = dict(frames=socket_batch.host_checks(library)["frames"], retained=nested)
    if stage >= 119:
        import test_disk_init_socket_open as socket_open
        nested = dict(frames=socket_open.host_checks(library)["frames"], retained=nested)
    if stage >= 120:
        import test_disk_init_socket_bind as socket_bind
        nested = dict(frames=socket_bind.host_checks(library)["frames"], retained=nested)
    if stage >= 121:
        import test_disk_init_socket_listen as socket_listen
        nested = dict(frames=socket_listen.host_checks(library)["frames"], retained=nested)
    if stage >= 122:
        import test_disk_init_socket_accept as socket_accept
        nested = dict(frames=socket_accept.host_checks(library)["frames"], retained=nested)
    if stage >= 123:
        import test_disk_init_socket_connect as socket_connect
        nested = dict(frames=socket_connect.host_checks(library)["frames"], retained=nested)
    if stage >= 124:
        import test_disk_init_mq_open as mq_open
        nested = dict(frames=mq_open.host_checks(library)["frames"], retained=nested)
    if stage >= 125:
        import test_disk_init_mq_attributes as mq_attributes
        nested = dict(frames=mq_attributes.host_checks(library)["frames"], retained=nested)
    if stage >= 126:
        import test_disk_init_mq_transfer as mq_transfer
        nested = dict(frames=mq_transfer.host_checks(library)["frames"], retained=nested)
    if stage >= 127:
        import test_disk_init_mq_notify as mq_notify
        nested = dict(frames=mq_notify.host_checks(library)["frames"], retained=nested)
    if stage >= 128:
        import test_disk_init_mq_access as mq_access
        nested = dict(frames=mq_access.host_checks(library)["frames"], retained=nested)
    if stage >= 129:
        import test_disk_init_mq_status as mq_status
        nested = dict(frames=mq_status.host_checks(library)["frames"], retained=nested)
    if stage >= 130:
        import test_disk_init_pidfd_open as pidfd_open
        nested = dict(frames=pidfd_open.host_checks(library)["frames"], retained=nested)
    if stage >= 131:
        import test_disk_init_pidfd_getfd as pidfd_getfd
        nested = dict(frames=pidfd_getfd.host_checks(library)["frames"], retained=nested)
    if stage >= 132:
        import test_disk_init_root_open as root_open
        nested = dict(frames=root_open.host_checks(library)["frames"], retained=nested)
    if stage >= 133:
        import test_disk_init_getdents as getdents
        nested = dict(frames=getdents.host_checks(library)["frames"], retained=nested)
    if stage >= 134:
        import test_disk_init_directory_ops as directory_ops
        nested = dict(frames=directory_ops.host_checks(library)["frames"], retained=nested)
    if stage >= 135:
        import test_disk_init_root_chdir as root_chdir
        nested = dict(frames=root_chdir.host_checks(library)["frames"], retained=nested)
    if stage >= 136:
        import test_disk_init_proc_links as proc_links
        nested = dict(frames=proc_links.host_checks(library)["frames"], retained=nested)
    if stage >= 137:
        import test_disk_init_anon_links as anon_links
        nested = dict(frames=anon_links.host_checks(library)["frames"], retained=nested)
    if stage >= 138:
        import test_disk_init_ioctl_cloexec as ioctl_cloexec
        nested = dict(frames=ioctl_cloexec.host_checks(library)["frames"], retained=nested)
    if stage >= 139:
        import test_disk_init_symlink as symlink
        nested = dict(frames=symlink.host_checks(library)["frames"], retained=nested)
    if stage >= 140:
        import test_disk_init_inode_checks as inode_checks
        nested = dict(frames=inode_checks.host_checks(library)["frames"], retained=nested)
    if stage >= 141:
        import test_disk_init_link_follow as link_follow
        nested = dict(frames=link_follow.host_checks(library)["frames"], retained=nested)
    if stage >= 142:
        import test_disk_init_link_mutations as link_mutations
        nested = dict(frames=link_mutations.host_checks(library)["frames"], retained=nested)
    if stage >= 143:
        import test_disk_init_open_tree as open_tree
        nested = dict(frames=open_tree.host_checks(library)["frames"], retained=nested)
    if stage >= 144:
        import test_disk_init_open_tree_attr as open_tree_attr
        nested = dict(frames=open_tree_attr.host_checks(library)["frames"], retained=nested)
    if stage >= 145:
        import test_disk_init_path_directory as path_directory
        nested = dict(frames=path_directory.host_checks(library)["frames"], retained=nested)
    if stage >= 146:
        import test_disk_init_root_stat_at as root_stat_at
        nested = dict(frames=root_stat_at.host_checks(library)["frames"], retained=nested)
    if stage >= 147:
        import test_disk_init_root_lookup as root_lookup
        nested = dict(frames=root_lookup.host_checks(library)["frames"], retained=nested)
    if stage >= 148:
        import test_disk_init_root_mutations as root_mutations
        nested = dict(frames=root_mutations.host_checks(library)["frames"], retained=nested)
    if stage >= 149:
        import test_disk_init_root_rename as root_rename
        nested = dict(frames=root_rename.host_checks(library)["frames"], retained=nested)
    if stage >= 150:
        import test_disk_init_root_attributes as root_attributes
        nested = dict(frames=root_attributes.host_checks(library)["frames"], retained=nested)
    if stage >= 151:
        import test_disk_init_root_xattr as root_xattr
        nested = dict(frames=root_xattr.host_checks(library)["frames"], retained=nested)
    if stage >= 152:
        import test_disk_init_root_components as root_components
        nested = dict(frames=root_components.host_checks(library)["frames"], retained=nested)
    if stage >= 153:
        import test_disk_init_root_access as root_access
        nested = dict(frames=root_access.host_checks(library)["frames"], retained=nested)
    if stage >= 154:
        import test_disk_init_root_readonly as root_readonly
        nested = dict(frames=root_readonly.host_checks(library)["frames"], retained=nested)
    if stage >= 155:
        import test_disk_init_fanotify_init as fanotify_init
        nested = dict(frames=fanotify_init.host_checks(library)["frames"], retained=nested)
    if stage >= 156:
        import test_disk_init_fanotify_mark as fanotify_mark
        nested = dict(frames=fanotify_mark.host_checks(library)["frames"], retained=nested)
    if stage >= 157:
        import test_disk_init_fanotify_links as fanotify_links
        nested = dict(frames=fanotify_links.host_checks(library)["frames"], retained=nested)
    if stage >= 158:
        import test_disk_init_root_openat2 as root_openat2
        nested = dict(frames=root_openat2.host_checks(library)["frames"], retained=nested)
    if stage >= 159:
        import test_disk_init_rseq_v2 as rseq_v2
        nested = dict(frames=rseq_v2.host_checks(library)["frames"], retained=nested)
    if stage >= 160:
        import test_disk_init_ldt_read as ldt_read
        nested = dict(frames=ldt_read.host_checks(library)["frames"], retained=nested)
    return nested
