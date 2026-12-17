set -euo pipefail
test "$(git rev-parse HEAD)" = "$GITHUB_SHA"
test -z "$(git status --porcelain=v1 --untracked-files=all)"
closure_output="$(mktemp -d "$RUNNER_TEMP/heptakernel-closure.XXXXXX")"
set +e
python3 -I -B tools/check_closure.py \
  > "$closure_output/closure-state.json" \
  2> "$closure_output/closure-state.stderr"
closure_exit=$?
set -e
test "$(git rev-parse HEAD)" = "$GITHUB_SHA"
test -z "$(git status --porcelain=v1 --untracked-files=all)"
mkdir -p build/linux-inventory
cp "$closure_output/closure-state.json" build/linux-inventory/closure-state.json
cp "$closure_output/closure-state.stderr" build/linux-inventory/closure-state.stderr
printf '%s\n' "$closure_exit" > build/linux-inventory/closure-state.exit
cat build/linux-inventory/closure-state.json
test "$closure_exit" -eq 2
python3 - "$GITHUB_SHA" <<'PY'
import hashlib, json, re, subprocess, sys
from pathlib import Path
root = Path("build/linux-inventory")
raw = (root / "closure-state.json").read_bytes()
report = json.loads(raw)
candidate = report["candidate_source"]
assert report["schema"] == "heptakernel.closure-check.v1"
assert report["status"] == "HOLD"
assert report["mechanical_conditions_complete"] is False
assert report["independently_qualified"] is False
assert candidate["schema"] == "heptakernel.candidate-source.v1"
assert candidate["problems"] == [], candidate["problems"]
assert isinstance(candidate["sha256"], str)
assert re.fullmatch(r"[0-9a-f]{64}", candidate["sha256"])
assert type(report["candidate_source_file_count"]) is int
assert report["candidate_source_file_count"] > 0
source_commit = subprocess.check_output(
    ["git", "rev-parse", "HEAD"], text=True).strip()
assert source_commit == sys.argv[1]
checker = Path("tools/check_closure.py").read_bytes()
receipt = {
    "schema": "heptakernel.closure-workflow-binding.v1",
    "source_commit": source_commit,
    "candidate_checkout_complete": True,
    "candidate_checkout_clean_before_and_after": True,
    "upstream_checkout_present_during_check": False,
    "checker_git_blob": subprocess.check_output(
        ["git", "rev-parse", "HEAD:tools/check_closure.py"], text=True).strip(),
    "checker_sha256": hashlib.sha256(checker).hexdigest(),
    "checker_exit_code": 2,
    "closure_report_sha256": hashlib.sha256(raw).hexdigest(),
    "closure_stderr_sha256": hashlib.sha256(
        (root / "closure-state.stderr").read_bytes()).hexdigest(),
    "candidate_source_sha256": candidate["sha256"],
    "candidate_source_file_count": report["candidate_source_file_count"],
    "closure_status": report["status"],
    "mechanical_conditions_complete": False,
    "independently_qualified": False,
}
(root / "closure-workflow-binding.json").write_text(
    json.dumps(receipt, sort_keys=True) + "\n")
print("CANDIDATE_SOURCE_SHA256:", candidate["sha256"])
print("FULL_LINUX_REWRITE:", report["status"])
PY
