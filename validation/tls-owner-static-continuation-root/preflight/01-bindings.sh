git config --global --add safe.directory "$GITHUB_WORKSPACE"
git config --global --add safe.directory "$GITHUB_WORKSPACE/.toolchain/hepta-core"
git config --global --add safe.directory "$GITHUB_WORKSPACE/.toolchain/hepta-kernel"
git config --global --add safe.directory "$GITHUB_WORKSPACE/.toolchain/tls-runtime-seed-source"
git config --global --add safe.directory "$GITHUB_WORKSPACE/build/tls-owner-continuation-author"
test "$(git rev-parse HEAD)" = c36d164c28c5a20becf5682b4963ba997ad7384a
test "$(git -C build/tls-owner-continuation-author rev-parse HEAD)" = "$GITHUB_SHA"
