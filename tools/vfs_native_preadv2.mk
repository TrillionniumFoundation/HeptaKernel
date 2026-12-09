# SPDX-License-Identifier: GPL-2.0-only
# Native HIA preadv2/pwritev2 composition with the independently versioned RWF owner.
HEPTA_LINK_DISJOINT_COMPILER_DIR ?= .toolchain/link-disjoint-compiler
NATIVE_VFS_PREADV2_BUILD_OUTPUT ?= build/native-vfs-preadv2-build
NATIVE_VFS_PREADV2_OUTPUT ?= build/native-vfs-preadv2

.PHONY: build-native-vfs-preadv2 test-native-vfs-preadv2
build-native-vfs-preadv2:
	python3 -I -S -B tools/build_hia_vfs_preadv2.py \
		--disjoint-compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" \
		--views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
		--core-compiler "$(HEPTA_COMPILER)" \
		--output "$(NATIVE_VFS_PREADV2_BUILD_OUTPUT)"

test-native-vfs-preadv2:
	python3 -I -S -B tests/test_x86_vfs_preadv2_syscalls.py \
		--disjoint-compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" \
		--views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
		--core-compiler "$(HEPTA_COMPILER)" \
		--output "$(NATIVE_VFS_PREADV2_OUTPUT)"

