set -euo pipefail
mkdir -p build/tls-owner-static-continuation-launch
trap 'code=$?; printf "%s\n" "$code" > build/tls-owner-static-continuation-launch/bindings.exit-code.txt' EXIT
python3 -I -S -B build/tls-owner-continuation-author/tools/preflight_disk_init_tls_owner_static_continuation.py \
  2>&1 | tee build/tls-owner-static-continuation-launch/bindings.preflight.log
test "$(git -C build/tls-owner-continuation-author hash-object tools/continue_disk_init_tls_owner_static.py)" = "$(git -C build/tls-owner-continuation-author rev-parse "$GITHUB_SHA:tools/continue_disk_init_tls_owner_static.py")"
mkdir -m 0700 /tmp/heptakernel-tls-static-continuation-execution
install -m 0400 build/tls-owner-continuation-author/tools/continue_disk_init_tls_owner_static.py /tmp/heptakernel-tls-static-continuation-execution/continue_disk_init_tls_owner_static.py
cmp --silent build/tls-owner-continuation-author/tools/continue_disk_init_tls_owner_static.py /tmp/heptakernel-tls-static-continuation-execution/continue_disk_init_tls_owner_static.py
python3 -I -S -B /tmp/heptakernel-tls-static-continuation-execution/continue_disk_init_tls_owner_static.py \
  --phase bindings \
  --output build/tls-owner-static-continuation/bindings \
  2>&1 | tee build/tls-owner-static-continuation-launch/bindings.combined.log
