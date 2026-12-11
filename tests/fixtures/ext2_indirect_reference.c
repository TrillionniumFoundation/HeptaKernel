/* SPDX-License-Identifier: GPL-2.0-only */
/* Ordinary readonly bounded-span oracle using the independent e2fsprogs library. */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <ext2fs/ext2fs.h>

static uint64_t number(const char *text) {
    char *end;
    errno = 0;
    unsigned long long value = strtoull(text, &end, 0);
    if (errno || !*text || *end || *text == '-') exit(2);
    return (uint64_t)value;
}

static void check(errcode_t error, const char *what) {
    if (error) {
        fprintf(stderr, "%s: %ld\n", what, (long)error);
        exit(1);
    }
}

int main(int argc, char **argv) {
    if (argc != 5) return 2;
    uint64_t offset = number(argv[3]), count = number(argv[4]);
    if (count > 1048576 || offset > INT64_MAX) return 2;
    ext2_filsys fs;
    ext2_file_t file;
    ext2_ino_t ino;
    unsigned got = 0;
    unsigned char *data = malloc(count ? (size_t)count : 1);
    if (!data) return 2;
    check(ext2fs_open(argv[1], EXT2_FLAG_64BITS, 0, 0, unix_io_manager, &fs), "open");
    check(ext2fs_namei(fs, EXT2_ROOT_INO, EXT2_ROOT_INO, argv[2], &ino), "namei");
    check(ext2fs_file_open(fs, ino, 0, &file), "file_open");
    check(ext2fs_file_llseek(file, offset, EXT2_SEEK_SET, NULL), "seek");
    check(ext2fs_file_read(file, data, (unsigned)count, &got), "read");
    if (fwrite(data, 1, got, stdout) != got) return 1;
    check(ext2fs_file_close(file), "file_close");
    check(ext2fs_close(fs), "close");
    free(data);
    return 0;
}
