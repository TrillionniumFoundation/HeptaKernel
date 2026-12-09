# SPDX-License-Identifier: GPL-2.0-only
# Native HIA preadv/pwritev composition over the unchanged canonical providers.
HEPTA_LINK_DISJOINT_COMPILER_DIR ?= .toolchain/link-disjoint-compiler
NATIVE_VFS_PREADV_BUILD_OUTPUT ?= build/native-vfs-preadv-build
NATIVE_VFS_PREADV_OUTPUT ?= build/native-vfs-preadv

.PHONY: build-native-vfs-preadv test-native-vfs-preadv
build-native-vfs-preadv:
	python3 -I -S -B tools/build_hia_vfs_preadv.py \
		--disjoint-compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" \
		--views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
		--core-compiler "$(HEPTA_COMPILER)" \
		--output "$(NATIVE_VFS_PREADV_BUILD_OUTPUT)"

test-native-vfs-preadv:
	python3 -I -S -B tests/test_x86_vfs_preadv_syscalls.py \
		--disjoint-compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" \
		--views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
		--core-compiler "$(HEPTA_COMPILER)" \
		--output "$(NATIVE_VFS_PREADV_OUTPUT)"

