set -eu
python3 -I -S -B - <<'PY'
import hashlib, json, os, sys
from pathlib import Path
root = Path.cwd()
sys.path[:0] = [str(root / "tools"), str(root / "tests")]
import test_disk_init_nonblock_runtime as guest
import linux_ofd_nonblock_reference as linux_reference
def identity(path):
    path = Path(path)
    raw = path.read_bytes()
    return {"path": str(path), "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
runtime_path = Path("build/disk-init-nonblock-runtime105/report.json")
binding_path = Path("build/disk-init-nonblock-runtime105-binding/report.json")
transport_path = Path("build/disk-init-nonblock-runtime105-transport/report.json")
guest_path = Path("build/disk-init-nonblock-runtime105-guest/report.json")
linux_path = Path("build/linux-ofd-nonblock-reference105/report.json")
binding = json.loads(binding_path.read_bytes())
transport = json.loads(transport_path.read_bytes())
observed = json.loads(guest_path.read_bytes())
linux = json.loads(linux_path.read_bytes())
reference_binding = linux_reference.verify_saved(linux)
built = guest.verify_inputs(observed)
assert built["status"] == "BUILT" and built["native_linked_object_count"] == 105
assert built["runtime_qualified"] is False
assert binding["schema"] == "heptakernel.disk-init-nonblock-runtime-binding-controls.v1"
assert binding["status"] == "PASS"
assert binding["rejection_controls"] == 223
assert binding["preserved_full_TLS_GET_rejection_controls"] == 179
assert binding["nonblock_binding_and_graph_controls"] == 44
assert binding["native_call_count"] == 43 and binding["native_export_count"] == 33
assert binding["native_object_count"] == 105
assert binding["guest_executions"] == binding["changed_images_executed"] == 0
assert transport["schema"] == "heptakernel.disk-init-nonblock-transport.v1"
assert transport["status"] == "PASS" and transport["host_transport_calls"] == 140
assert transport["begin_refusal_cases"] == 14 and transport["provider_return_cases"] == 126
assert transport["explicit_callee_test_doubles"] is True
assert transport["real_hia_owner_executions"] == transport["guest_executions"] == 0
assert observed["schema"] == "heptakernel.disk-init-nonblock-runtime-qualification.v1"
assert observed["status"] == "PASS" and observed["nonblock_guest_qualified"] is True
assert observed["runtime_qualified"] is False and observed["full_linux_acceptance"] == "HOLD"
assert observed["guest_boots"] == 4 and observed["actual_syscalls"] == 158
assert observed["completed_returns"] == 154 and observed["real_terminal_syscalls"] == 4
assert observed["full_intermediate_buffer_bytes"] == 4096 * 154
assert observed["exact_return_register_bytes"] == 160 * 154
assert observed["terminal_sidecar_bytes"] == 4 * 160
assert observed["new_pinned_reference_boots"] == 0
assert observed["actual_Linux_host_history_syscalls"] == 158
assert linux["cases"] == 604 and linux["pinned_linux_boots"] == 2
assert linux["host_tested_syscalls"] == 1208 and linux["pinned_tested_syscalls"] == 2416
runtime_identity = guest.identity(runtime_path.resolve())
assert binding["runtime_report"] == transport["runtime_report"] == observed["runtime_report"] == runtime_identity
cases = observed["results"]
assert len(cases) == 4
assert {(row["case"]["board"], row["case"]["variant"]) for row in cases} == {
    ("pc", "a"), ("pc", "b"), ("q35", "a"), ("q35", "b")}
assert all(row["status"] == "PASS" and row["disk_unchanged"] is True for row in cases)
assert all(row["runtime_image"] == built["executable"]["image"] for row in cases)
assert sum(row["observations"]["actual_syscalls"] for row in cases) == 158
assert sum(row["observations"]["completed_returns"] for row in cases) == 154
receipt = {
    "schema": "heptakernel.nonblock-runtime-ci.v1",
    "status": "PASS",
    "source_commit": os.environ["GITHUB_SHA"],
    "native_objects": 105,
    "native_calls": 43,
    "native_exports": 33,
    "runtime_report": identity(runtime_path),
    "binding_report": identity(binding_path),
    "transport_report": identity(transport_path),
    "guest_report": identity(guest_path),
    "linux_reference_report": identity(linux_path),
    "replayed_linux_reference_binding": reference_binding,
    "binding_rejection_controls": 223,
    "preserved_TLS_GET_controls": 179,
    "new_nonblock_controls": 44,
    "explicit_callee_double_transport_calls": 140,
    "heptakernel_guest_boots": 4,
    "heptakernel_guest_syscalls": 158,
    "completed_guest_returns": 154,
    "full_buffer_observation_bytes": 4096 * 154,
    "actual_linux_host_history_syscalls": 158,
    "separate_pinned_reference_cases": 604,
    "separate_pinned_linux_boots": 2,
    "same_history_pinned_linux_boots": 0,
    "nonblock_guest_qualified": True,
    "original104_prefix_retained": True,
    "original_default102_target_matrix_requalified_here": False,
    "default_kernel_replacement": False,
    "runtime_qualified": False,
    "full_linux_acceptance": "HOLD",
}
out = Path("build/nonblock-runtime-ci/report.json")
out.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
print("HEPTAKERNEL_NONBLOCK_RUNTIME_RECEIPT_BEGIN")
print(json.dumps(receipt, sort_keys=True))
print("HEPTAKERNEL_NONBLOCK_RUNTIME_RECEIPT_END")
PY
git diff --exit-code
git diff --cached --exit-code
test "$(git rev-parse HEAD)" = "$GITHUB_SHA"
