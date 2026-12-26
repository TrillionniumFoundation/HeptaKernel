#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run every disk-init query family on a single pair of linked images."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
from build_disk_init_integrated_queries import compose
from build_disk_init_credential_queries import digest, require, run
from runtime103_qmp_binding import strict_json
import disk_init_query_guest as guest
import test_disk_init_cpu_queries as cpu
import test_disk_init_credential_guest as cred
import test_disk_init_rlimit as limit
import test_disk_init_transfer_guest as transfer
import test_disk_init_transfer_queries as streams
import test_disk_init_uname as uts

FAMILIES = dict(credentials=cred, uname=uts, nofile=limit, cpu=cpu, transfer=transfer)
ELFS = {"guest.elf": "linked_sha256", "guest32.elf": "image_sha256"}


def hash_file(path):
    return digest(path.read_bytes())


def verify_images(directory, link):
    for filename, field in ELFS.items():
        require(hash_file(directory / filename) == link[field], f"changed {filename}")


def verify_build(build):
    report = strict_json((build / "integrated.json").read_bytes())
    image = build / "image"
    link = report["link"]
    require(link == strict_json((image / "report.json").read_bytes()), "different link report")
    count = 104 + int("device_activation" in link)
    require(link["status"] == "PASS" and link["native_objects"] == count
            and link["replaced_frame_bridge"] is True and link["full_linux_acceptance"] == "HOLD"
            and link["default_profile_changed"] is False, "wrong integration lane")
    require(set(link["stacks"]) == {"boot", "fault", "syscall", "callback"}
            and all(v["status"] == "PASS" for v in link["stacks"].values()), "stack proofs")
    source = compose()
    require((build / "bridge.hepta").read_bytes() == source and digest(source) == report["source"]
            and report["functions"] == source.count(b"\nfn "), "frame source drift")
    objects = [*sorted((image / "native").glob("*.o")), image / "boot-observe.o",
               image / "memory-paging.o"]
    if "device_activation" in link:
        import disk_init_device_activate as device
        activation = link["device_activation"]
        objects.insert(-1, image / "device-activate.o")
        require(hash_file(objects[-2]) == activation["object_sha256"]
                and digest(device.source()) == activation["source_sha256"]
                and activation["bootcall_records"] == 12 and activation["bootcall_relocations"] == 8,
                "device activation differs")
    if "task_controls" in link:
        import build_disk_init_task_controls as task
        controls = link["task_controls"]
        require(hash_file(objects[75]) == controls["object_sha256"]
                and hash_file(image / "task.hepta") == digest(task.compose_task()) == controls["source_sha256"]
                and (controls["offset"], controls["size"]) == (task.OFFSET, task.SIZE),
                "task controls differ")
    require(len(objects) == len(report["providers"]) == count and
            {p.name: hash_file(p) for p in objects} == report["providers"], "object inventory")
    require(hash_file(build / "frame.o") == hash_file(objects[26]) == link["frame_bridge_sha256"],
            "frame identity")
    verify_images(image, link)
    with TemporaryDirectory() as tmp:
        library = Path(tmp) / "providers.so"
        run("ld", "-shared", "-z", "noexecstack", "-z", "defs", "-o", library, *objects)
        require(hash_file(library) == hash_file(build / "providers.so") == report["host_sha256"],
                "host projection differs")
    return report


def host(library, with_task, *, memlock=False, personality=False):
    # Run the limit oracle in a separate process so the runner keeps its descriptor budget.
    oracle = int(subprocess.check_output([sys.executable, "-I", "-S", "-B", limit.__file__,
                                         "--linux-child", library], timeout=30))
    topology = cpu.host_checks(library, memlock=memlock, personality=personality)
    limits = topology["retained"]
    names = limits["retained"]
    identity = names["retained"]
    io = streams.exercise(library, personality=personality)
    require(io["retained"] == names, "base regressions differ")
    counts = dict(credentials=sum(identity["triples_by_completed_stores"]) +
                  sum(identity[k] for k in ("groups", "identities", "shape_refusals", "stopped_refusals")),
                  uname=sum(names[k] for k in ("success", "efault", "stopped")),
                  nofile=limits["full_frames"], cpu=topology["full_frames"],
                  sendfile=io["transfer_calls"][40], copy_file_range=io["transfer_calls"][326])
    require(counts == dict(credentials=4031, uname=4105, nofile=5887, cpu=5466,
                           sendfile=2302, copy_file_range=2412), "changed frame coverage")
    linux = dict(nofile=oracle, cpu=topology["linux"]["comparisons"],
                 credentials=identity["host_linux_order"])
    require(linux == dict(nofile=38, cpu=40, credentials=8), "Linux checks")
    result = dict(frame_cases=counts, linux_checks=linux)
    if with_task:
        import test_disk_init_task_controls as task
        task_report = task.host_checks(library)
        linux["task"] = int(subprocess.check_output([sys.executable, "-I", "-S", "-B", task.__file__,
                                                     "--linux-child", library], timeout=30))
        require(linux["task"] == 528 and task_report == dict(frames=4771, shapes=18, stopped=12),
                "task checks")
        counts["task"] = task_report["frames"]
        result["task_refusals"] = {k: task_report[k] for k in ("stopped", "shapes")}
    result["total_frames"] = sum(counts.values())
    return result


def programs(build, output, wrapper, replay, families, link):
    jobs = []
    for name, module in families.items():
        folder = output / name
        if not replay:
            folder.mkdir()
            for filename in ELFS:
                shutil.copyfile(build / "image" / filename, folder / filename)
        verify_images(folder, link)
        code, page, count = module.workload()
        with TemporaryDirectory() as tmp:
            disk = guest.assemble(Path(tmp), code)
        jobs.extend((folder, board, code, page, count, disk) for board in ("pc", "q35"))

    def execute(job):
        folder, board, code, page, count, disk = job
        first = None if replay else guest.boot(folder, board, wrapper, code)
        observed = guest.observe(folder, board, wrapper)
        require(replay or observed == first, "wire replay differs")
        verify_images(folder, link)
        require((folder / board / "disk.img").read_bytes() == disk, "wrong workload disk")
        return dict(family=folder.name, board=board, disk_sha256=digest(disk),
                    **cred.check(observed, page, count))

    with ThreadPoolExecutor(max_workers=2) as pool:
        return list(pool.map(execute, jobs))

def campaign(build, output, wrapper, replay):
    report = verify_build(build)
    link = report["link"]
    if not replay:
        output.mkdir(parents=True, exist_ok=False)
    families = dict(FAMILIES)
    if "task_controls" in link:
        import test_disk_init_task_controls as task
        families["task"] = task
    results = programs(build, output, wrapper, replay, families, link)
    checks = host(build / "providers.so", "task_controls" in link)
    require(verify_build(build) == report, "build changed during campaign")
    result = dict(status="PASS", full_linux_acceptance="HOLD", image_sha256=link["image_sha256"],
                  build_sha256=hash_file(build / "integrated.json"), qemu_sha256=hash_file(wrapper),
                  host=checks, guest=dict(boots=len(results), cases=results,
                                         syscalls=sum(v["syscalls"] for v in results)))
    path = output / "report.json"
    if replay:
        require(strict_json(path.read_bytes()) == result, "saved result differs")
    else:
        path.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--qemu", type=Path, required=True)
    parser.add_argument("--replay", action="store_true", help="recheck saved QMP wire and rerun host checks")
    args = parser.parse_args()
    data = campaign(args.build.resolve(strict=True), args.output.resolve(),
                    args.qemu.resolve(strict=True), args.replay)
    print(json.dumps(dict(host=data["host"], boots=data["guest"]["boots"],
                          fresh_boots=0 if args.replay else data["guest"]["boots"],
                          syscalls=data["guest"]["syscalls"], image_sha256=data["image_sha256"])))
