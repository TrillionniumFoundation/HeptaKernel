# SPDX-License-Identifier: GPL-2.0-only
# Invoke from the repository root with: make -f tools/linux_rbtree_traverse_v1.mk TARGET
PYTHON ?= python3
HIA_CORE_COMPILER ?=
HIA_DISJOINT_COMPILER_DIR ?=
RBTREE_TRAVERSE_OUTPUT ?= build/native-linux-rbtree-traverse-v1
RBTREE_TRAVERSE_AUTHOR_REPORT ?= build/native-linux-rbtree-traverse-v1-author.json
RBTREE_TRAVERSE_BUILD_REPORT ?=
RBTREE_TRAVERSE_SAVED_REPORT ?= $(RBTREE_TRAVERSE_OUTPUT)/report.json
RBTREE_TRAVERSE_REPLAY_OUTPUT ?= build/native-linux-rbtree-traverse-v1-replay

.PHONY: check-native-linux-rbtree-traverse-v1 native-linux-rbtree-traverse-v1 verify-native-linux-rbtree-traverse-v1
check-native-linux-rbtree-traverse-v1:
	$(PYTHON) -I -S -B tools/author_linux_rbtree_traverse_v1.py --check --report "$(RBTREE_TRAVERSE_AUTHOR_REPORT)"
native-linux-rbtree-traverse-v1:
	@test -n "$(HIA_CORE_COMPILER)" && test -n "$(HIA_DISJOINT_COMPILER_DIR)"
	$(PYTHON) -I -S -B tests/test_linux_rbtree_traverse_v1_native.py --core-compiler "$(HIA_CORE_COMPILER)" --disjoint-compiler-dir "$(HIA_DISJOINT_COMPILER_DIR)" $(if $(strip $(RBTREE_TRAVERSE_BUILD_REPORT)),--build-report "$(RBTREE_TRAVERSE_BUILD_REPORT)",) --output "$(RBTREE_TRAVERSE_OUTPUT)"
verify-native-linux-rbtree-traverse-v1:
	$(PYTHON) -I -S -B tests/replay_linux_rbtree_traverse_v1.py --report "$(RBTREE_TRAVERSE_SAVED_REPORT)" --output "$(RBTREE_TRAVERSE_REPLAY_OUTPUT)"
