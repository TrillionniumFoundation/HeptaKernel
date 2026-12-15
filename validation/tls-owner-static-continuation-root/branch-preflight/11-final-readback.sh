set -euo pipefail
mkdir -p build/tls-owner-static-continuation-launch
trap 'code=$?; printf "%s\n" "$code" > build/tls-owner-static-continuation-launch/final-readback.exit-code.txt' EXIT
test "$(git -C build/tls-owner-continuation-author hash-object tools/continue_disk_init_tls_owner_static.py)" = "$(git -C build/tls-owner-continuation-author rev-parse "$GITHUB_SHA:tools/continue_disk_init_tls_owner_static.py")"
mkdir -m 0700 /tmp/heptakernel-tls-static-continuation-execution
install -m 0400 build/tls-owner-continuation-author/tools/continue_disk_init_tls_owner_static.py /tmp/heptakernel-tls-static-continuation-execution/continue_disk_init_tls_owner_static.py
cmp --silent build/tls-owner-continuation-author/tools/continue_disk_init_tls_owner_static.py /tmp/heptakernel-tls-static-continuation-execution/continue_disk_init_tls_owner_static.py
python3 -I -S -B /tmp/heptakernel-tls-static-continuation-execution/continue_disk_init_tls_owner_static.py \
  --phase final-readback \
  --output build/tls-owner-static-continuation/final-readback \
  --previous build/tls-owner-static-continuation-inputs/verify-manifest \
  --previous-manifest-sha256 '${{ needs['verify-manifest'].outputs.checkpoint_sha256 }}' \
  --previous-checkpoint-id '${{ needs['verify-manifest'].outputs.checkpoint_id }}' \
  2>&1 | tee build/tls-owner-static-continuation-launch/final-readback.combined.log
