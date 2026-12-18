import hashlib
import json
import os
import sys
from pathlib import Path

raw = sys.stdin.buffer.read()
value = json.loads(raw)
task = Path("/data/heptakernel-284970-build/waitid-admission-fba42e-96-archive01")
assert value["task"] == str(task)
assert set(value["files"]) == {
    "archive_engine.py", "archive-driver.py", "archive-config.json", "archive-launcher.py"}
task.mkdir(mode=0o700, exist_ok=False)
(task / "tmp").mkdir(mode=0o700)
for name, row in value["files"].items():
    path = task / name
    assert path.parent == task
    data = row["content"].encode("utf-8")
    assert len(data) == row["bytes"]
    assert hashlib.sha256(data).hexdigest() == row["sha256"]
    assert hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest() == row["git_blob_sha1"]
    with path.open("xb") as stream:
        stream.write(data)
with (task / "archive-launch-inputs.json").open("xb") as stream:
    stream.write(raw)
python = "/data/heptakernel-284970-build/python312-original-release-001/root"
argv = [
    "/usr/bin/bwrap", "--ro-bind", "/", "/", "--bind", str(task / "tmp"), "/tmp",
    "--dev", "/dev", "--bind", str(task), str(task),
    "--ro-bind", python + "/usr/bin/python3.12", "/usr/bin/python3.12",
    "--ro-bind", python + "/usr/lib/python3.12", "/usr/lib/python3.12",
    "--unsetenv", "LD_LIBRARY_PATH", "--unsetenv", "LD_PRELOAD",
    "--setenv", "PATH", "/usr/sbin:/usr/bin:/sbin:/bin",
    "--setenv", "LC_ALL", "C", "--setenv", "TMPDIR", str(task / "tmp"),
    "--chdir", str(task), "--", "/usr/bin/python3.12", "-I", "-S", "-B",
    str(task / "archive-driver.py")]
with (task / "archive-bwrap-request.json").open("x") as stream:
    json.dump(argv, stream, indent=2)
    stream.write("\n")
os.execv(argv[0], argv)
