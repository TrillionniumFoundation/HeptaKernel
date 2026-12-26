#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Recheck all ten user programs and host oracles on the same resource-phase build."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
from build_disk_init_credential_queries import digest, require, run
from build_disk_init_directory_statx import compose_directory_statx
from disk_init_boot_resources import source as resource_source
from runtime103_qmp_binding import strict_json
import test_disk_init_compat as compat
import test_disk_init_integrated_queries as matrix
import test_disk_init_task_controls as task
import test_disk_init_directories as directories
import test_disk_init_directory_rename as rename
import test_disk_init_directory_statx as statx

FAMILIES = dict(matrix.FAMILIES, task=task, directories=directories, rename=rename,
                directory_statx=statx, compat=compat)


def verify(build):
    report = strict_json((build / "compat.json").read_bytes())
    link, image = report["link"], build / "image"
    timer = "timer_handoff" in link
    require(link == strict_json((image / "report.json").read_bytes()) and link["status"] == "PASS"
            and link["full_linux_acceptance"] == "HOLD" and not link["default_profile_changed"]
            and link["native_objects"] == 104 + timer and link["assembly_calls"] == 27 - timer, "profile mismatch")
    require(set(link["stacks"]) == {"boot", "fault", "syscall", "callback"}
            and all(r["status"] == "PASS" for r in link["stacks"].values()), "stack evidence")
    matrix.verify_images(image, link)
    objects = [*sorted((image / "native").glob("*.o")), image / "boot-observe.o",
               image / "boot-resources.o"]
    if timer:
        import disk_init_timer_handoff as handoff
        objects.insert(-1, image / "timer-handoff.o")
        info = link["timer_handoff"]
        require(matrix.hash_file(objects[-2]) == info["object_sha256"] and
                digest(handoff.source()) == matrix.hash_file(image / "timer-handoff.hepta") == info["source_sha256"],
                "timer identity")
    require(len(objects) == len(report["providers"]) == link["native_objects"] and
            {p.name: matrix.hash_file(p) for p in objects} == report["providers"], "provider inventory")
    require((build / "bridge.hepta").read_bytes() == compat.compose()
            and matrix.hash_file(build / "bridge.hepta") == report["source"]
            and matrix.hash_file(objects[26]) == link["frame_bridge_sha256"] == matrix.hash_file(build / "frame.o"),
            "frame identity")
    controls = link["task_controls"]
    composer = compose_directory_statx
    if "profile" in controls:
        from disk_init_usercopy_profiles import PROFILES
        profile = PROFILES[controls["profile"]]
        require(controls["object_sha256"] == profile.sha256, "selected profile identity")
        composer = profile.compose
    require(controls["directory_statx"] and controls["directory_rename"]
            and (image / "task.hepta").read_bytes() == composer()
            and matrix.hash_file(image / "task.hepta") == controls["source_sha256"]
            and matrix.hash_file(objects[75]) == controls["object_sha256"], "directory identity")
    resources = link["boot_resources"]
    require(resources["publishes_phase"] and resources["admitted_objects"] == 8
            and resources["bootcall_records"] == 14 and resources["bootcall_relocations"] == 10
            and resources["source_sha256"] == digest(resource_source(True))
            and resources["object_sha256"] == matrix.hash_file(objects[-1]), "startup identity")
    with TemporaryDirectory() as tmp:
        lib = Path(tmp) / "providers.so"
        run("ld", "-shared", "-z", "noexecstack", "-z", "defs", "-o", lib, *objects)
        require(matrix.hash_file(lib) == report["host_sha256"] == matrix.hash_file(build / "providers.so"),
                "different host projection")
    return report


def host(library, extra, volume):
    checks = matrix.host(library, True)
    if extra:
        nested = list(extra.values())[-1].host_checks(library)
        for name in reversed(extra):
            require(nested["frames"] == {"fallocate":4484, "truncate":4339}[name], "provider frame count")
            checks["frame_cases"][name] = nested["frames"]
            nested = nested["retained"]
            cmd = [sys.executable, "-I", "-S", "-B", extra[name].__file__, "--linux-child", library]
            if name == "fallocate":
                outcome = strict_json(subprocess.check_output([*cmd, volume], timeout=60))
                require(outcome["matches"] == (770 if outcome["zero_range"] else 550), "fallocate oracle")
                checks["linux_checks"][name] = outcome["matches"]
                checks["linux_zero_range"] = outcome["zero_range"]
            else:
                n = int(subprocess.check_output(cmd, timeout=60))
                require(n == 222, "truncate oracle")
                checks["linux_checks"][name] = n
        sx = nested
    else:
        sx = statx.host_checks(library)
    ren = sx["retained"]
    dirs = ren["retained"]
    counts = dict(directories=dirs["frames"], rename=ren["frames"], statx=sx["frames"],
                  delegated=sx["fallback"], compat=compat.host_checks(library))
    require(counts == dict(directories=4260, rename=2208, statx=4384, delegated=9, compat=4324)
            and dirs["controls"]["frames"] == checks["frame_cases"]["task"], "host coverage")
    checks["frame_cases"].update(counts)
    checks["total_frames"] = sum(checks["frame_cases"].values())
    checks["linux_checks"]["compat"] = compat.linux_checks()
    for name, module, expected in (("directories", directories, 3584), ("rename", rename, 250),
                                   ("statx", statx, 448)):
        n = int(subprocess.check_output([sys.executable, "-I", "-S", "-B", module.__file__,
                                         "--linux-child", library], timeout=60))
        require(n == expected, "Linux coverage shifted")
        checks["linux_checks"][name] = n
    return checks


def campaign(build, output, wrapper, replay, volume=None):
    manifest = verify(build)
    if not replay:
        output.mkdir(parents=True, exist_ok=False)
    selection = manifest["link"]["task_controls"].get("profile", "directory-statx")
    require(selection in ("directory-statx", "fallocate", "truncate"), "no tests for selected usercopy")
    extra = {}
    if selection in ("fallocate", "truncate"):
        import test_disk_init_fallocate as fa
        extra["fallocate"] = fa
    if selection == "truncate":
        import test_disk_init_truncate as tr
        extra["truncate"] = tr
    checks = host(build / "providers.so", extra, volume or output)
    families = FAMILIES | extra
    rows = matrix.programs(build, output, wrapper, replay, families, manifest["link"])
    require(verify(build) == manifest and len(rows) == len(families)*2, "image drift or incomplete matrix")
    result = dict(status="PASS", full_linux_acceptance="HOLD", image_sha256=manifest["link"]["image_sha256"],
                  host=checks, guest=dict(boots=len(rows), syscalls=sum(row["syscalls"] for row in rows),
                                         cases=rows), build_sha256=matrix.hash_file(build / "compat.json"),
                  qemu_sha256=matrix.hash_file(wrapper))
    path = output / "report.json"
    if replay:
        require(strict_json(path.read_bytes()) == result, "saved matrix differs")
    else:
        path.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--qemu", type=Path, required=True)
    parser.add_argument("--replay", action="store_true")
    parser.add_argument("--linux-volume", type=Path, help="temporary Linux oracle files on a chosen filesystem")
    args = parser.parse_args()
    result = campaign(args.build.resolve(strict=True), args.output.resolve(),
                      args.qemu.resolve(strict=True), args.replay, args.linux_volume)
    print(json.dumps(dict(host=result["host"], fresh_boots=0 if args.replay else result["guest"]["boots"],
                          syscalls=result["guest"]["syscalls"], image=result["image_sha256"])))
