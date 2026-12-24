"""Create only the two reviewed ordinary host temporary directories."""
import json
import os
import stat

BASE = "/home/qian-qi/.heptakernel-active-6caa/linux-jiffies-clock-hz-ordinary-native-desktop-r1"
PARENT = BASE + "/tmp"
NAMES = ("run", "verify")
report = {
    "schema": "heptakernel.jiffies-clock-hz-host-tempdirs.v1",
    "status": "FAIL",
    "base": BASE,
    "parent": PARENT,
    "before": {},
    "created": [],
    "after": {},
    "project_imports": 0,
    "child_processes": 0,
    "subject_loads": 0,
    "subject_calls": 0,
}
fds = []

def checked_directory(path):
    if not os.path.isabs(path) or os.path.realpath(path) != path:
        raise ValueError("directory is not canonical: " + path)
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    fds.append(fd)
    info = os.fstat(fd)
    if not stat.S_ISDIR(info.st_mode):
        raise ValueError("not a directory: " + path)
    if os.readlink("/proc/self/fd/" + str(fd)) != path:
        raise ValueError("opened directory identity differs: " + path)
    return fd

def inspect_target(parent_fd, name):
    try:
        item = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    except FileNotFoundError:
        return {"path": PARENT + "/" + name, "exists": False}
    if not stat.S_ISDIR(item.st_mode):
        raise ValueError("target is not an ordinary directory: " + name)
    if item.st_uid != os.getuid() or stat.S_IMODE(item.st_mode) != 0o700:
        raise ValueError("target ownership or mode differs: " + name)
    child_fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                       dir_fd=parent_fd)
    try:
        actual = os.fstat(child_fd)
        if (actual.st_dev, actual.st_ino) != (item.st_dev, item.st_ino):
            raise ValueError("target changed while opening: " + name)
        if os.listdir(child_fd):
            raise ValueError("target is not empty: " + name)
        if os.readlink("/proc/self/fd/" + str(child_fd)) != PARENT + "/" + name:
            raise ValueError("opened target path differs: " + name)
        return {
            "path": PARENT + "/" + name,
            "exists": True,
            "mode": stat.S_IMODE(actual.st_mode),
            "uid": actual.st_uid,
            "device": actual.st_dev,
            "inode": actual.st_ino,
            "empty": True,
        }
    finally:
        os.close(child_fd)

try:
    if PARENT != BASE + "/tmp":
        raise ValueError("unexpected parent")
    base_fd = checked_directory(BASE)
    parent_fd = checked_directory(PARENT)
    parent_link = os.stat("tmp", dir_fd=base_fd, follow_symlinks=False)
    parent_opened = os.fstat(parent_fd)
    if (parent_link.st_dev, parent_link.st_ino) != (
            parent_opened.st_dev, parent_opened.st_ino):
        raise ValueError("parent is not the opened base child")
    for name in NAMES:
        report["before"][name] = inspect_target(parent_fd, name)
    for name in NAMES:
        if not report["before"][name]["exists"]:
            os.mkdir(name, 0o700, dir_fd=parent_fd)
            report["created"].append(PARENT + "/" + name)
    for name in NAMES:
        report["after"][name] = inspect_target(parent_fd, name)
        if not report["after"][name]["exists"]:
            raise ValueError("target absent after preparation: " + name)
    report["status"] = "PREPARED"
except BaseException as error:
    report["error_type"] = type(error).__name__
    report["error"] = str(error)
    raise
finally:
    for fd in reversed(fds):
        os.close(fd)
    print(json.dumps(report, sort_keys=True))
