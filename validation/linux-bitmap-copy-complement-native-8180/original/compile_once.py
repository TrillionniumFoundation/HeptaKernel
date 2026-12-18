from pathlib import Path
import hashlib
import json
import os
import resource
import stat
import subprocess
import time

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT / "source/src/linux_bitmap_copy_complement_packed.hepta.in"
ORIGINAL = Path("/workspace/scratch/8180d1087e74/views3-local-original-02/complete-inputs/restored/ordinary/compiler")
OUT = ROOT / "compile-01"

def identity(data):
    return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()}

def read_regular(path):
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or path.is_symlink():
        raise ValueError("Expected regular input: " + str(path))
    data = path.read_bytes()
    after = path.lstat()
    if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns):
        raise ValueError("Input changed: " + str(path))
    return data

def limits():
    resource.setrlimit(resource.RLIMIT_CPU, (120, 120))
    resource.setrlimit(resource.RLIMIT_AS, (2 * 1024 ** 3, 2 * 1024 ** 3))
    resource.setrlimit(resource.RLIMIT_FSIZE, (1024 ** 2, 1024 ** 2))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

def main():
    source = read_regular(SOURCE)
    compiler = read_regular(ORIGINAL)
    if identity(source)["git_blob"] != "1b2de6a5d6060ff20f0f03786ec03b70f9779062":
        raise ValueError("Unexpected HIA source")
    if identity(compiler) != {"bytes": 810457, "sha256": "58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4", "git_blob": "56a78bd57f33313b8ecbec3a87cf10794940956f"}:
        raise ValueError("Unexpected qualified compiler")
    OUT.mkdir(mode=0o700)
    executable = OUT / "compiler"
    executable.write_bytes(compiler)
    executable.chmod(0o500)
    report = {"schema": "heptakernel.bitmap-copy-complement-packed-double-compile.v1", "status": "STARTED",
              "source": identity(source), "compiler": identity(compiler), "commands": [],
              "new_bootstrap_runs": 0, "new_native_entries": 0, "new_guest_entries": 0}
    outputs = []
    try:
        for number in (1, 2):
            stdout = OUT / ("compile-" + str(number) + ".stdout")
            stderr = OUT / ("compile-" + str(number) + ".stderr")
            row = {"label": "compile-" + str(number), "argv": [str(executable)],
                   "cwd": str(OUT), "environment": {"PATH": "", "LC_ALL": "C"}, "timeout_seconds": 120}
            report["commands"].append(row)
            started = time.monotonic()
            with stdout.open("xb") as out, stderr.open("xb") as err:
                process = subprocess.Popen([str(executable)], cwd=OUT, env=row["environment"],
                                           stdin=subprocess.PIPE, stdout=out, stderr=err,
                                           close_fds=True, preexec_fn=limits)
                try:
                    process.communicate(source, timeout=120)
                except BaseException:
                    process.kill()
                    process.wait()
                    raise
                finally:
                    row["elapsed_seconds"] = time.monotonic() - started
                    row["exit_code"] = process.returncode
            stdout.chmod(0o600)
            stderr.chmod(0o600)
            raw = stdout.read_bytes()
            row["stdout"] = identity(raw)
            row["stderr"] = identity(stderr.read_bytes())
            if process.returncode != 0 or stderr.stat().st_size != 0:
                raise ValueError("Compiler failed: " + row["label"])
            outputs.append(raw)
        if outputs[0] != outputs[1] or not outputs[0].startswith(b"\x7fELF"):
            raise ValueError("Compiler outputs differ or are not ELF")
        target = OUT / "bitmap-copy-complement-packed.o"
        target.write_bytes(outputs[0])
        target.chmod(0o600)
        if read_regular(SOURCE) != source or read_regular(ORIGINAL) != compiler:
            raise ValueError("Original input changed")
        report.update(status="DOUBLE_COMPILE_IDENTICAL", object=identity(outputs[0]), full_source_and_compiler_unchanged=True)
    except BaseException as exc:
        report.update(status="FAIL", error=type(exc).__name__ + ": " + str(exc))
        raise
    finally:
        (OUT / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(report, sort_keys=True))

if __name__ == "__main__":
    main()
