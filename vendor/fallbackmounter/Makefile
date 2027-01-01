CC ?= gcc
PREFIX ?= /usr/local
BINDIR ?= $(PREFIX)/bin
MANDIR ?= $(PREFIX)/share/man/man1
SHAREDIR ?= $(PREFIX)/share/fallbackmounter
STATIC ?= 1
# Baseline ISA so the compiled objects run on other CPUs of the same architecture.
# Override with MARCH=native for a host-only build.
MARCH ?=

CPPFLAGS += -D_GNU_SOURCE -D_FILE_OFFSET_BITS=64 -DHAVE_UNISTD_H
CPPFLAGS += -Ithird_party/zlib -Ithird_party/bzip2 -Ithird_party/lz4 -Ithird_party/zstd/lib
CPPFLAGS += -Ithird_party/xz/liblzma/api -Ithird_party/xz/liblzma/common -Ithird_party/xz/common
CPPFLAGS += -Ithird_party/xz/liblzma/check -Ithird_party/xz/liblzma/delta -Ithird_party/xz/liblzma/lz
CPPFLAGS += -Ithird_party/xz/liblzma/lzma -Ithird_party/xz/liblzma/rangecoder -Ithird_party/xz/liblzma/simple
CPPFLAGS += -DHAVE_CONFIG_H -Ithird_party/xz -DZSTD_DISABLE_ASM
CPPFLAGS += -Ithird_party/argon2/include -Ithird_party/argon2/src -Ithird_party/sqlite
CPPFLAGS += -Ithird_party/unarr -Ithird_party/unarr/common
CPPFLAGS += -DHAVE_ZLIB -DHAVE_BZIP2 -DHAVE_LIBLZMA -DHAVE_ZSTD -DHAVE_LZ4 -DHAVE_7Z -DZ7_PPMD_SUPPORT -D_7ZIP_ST
CFLAGS ?= -O2 -g
CFLAGS += -std=c11 -Wall -Wextra -Wpedantic -Wno-format-truncation -pthread
HOST_ARCH := $(shell uname -m 2>/dev/null)
ifeq ($(MARCH),)
ifeq ($(HOST_ARCH),x86_64)
CFLAGS += -march=x86-64 -mtune=generic
endif
ifeq ($(HOST_ARCH),i686)
CFLAGS += -march=i686 -mtune=generic
endif
ifeq ($(HOST_ARCH),i386)
CFLAGS += -march=i686 -mtune=generic
endif
else
CFLAGS += -march=$(MARCH)
endif
LDFLAGS += -pthread
LDLIBS += -lm
HAVE_STATIC := $(shell tmp=$$(mktemp); printf 'int main(void){return 0;}\n' | $(CC) -static -x c - -o $$tmp >/dev/null 2>&1 && echo yes; rm -f $$tmp)
ifeq ($(STATIC),1)
ifeq ($(HAVE_STATIC),yes)
LDFLAGS += -static
else
LDLIBS += -ldl
endif
else
LDLIBS += -ldl
endif

ZLIB_SRCS := $(wildcard third_party/zlib/*.c)
BZ2_SRCS := third_party/bzip2/blocksort.c third_party/bzip2/bzlib.c third_party/bzip2/compress.c \
            third_party/bzip2/crctable.c third_party/bzip2/decompress.c third_party/bzip2/huffman.c \
            third_party/bzip2/randtable.c
LZ4_SRCS := third_party/lz4/lz4.c third_party/lz4/lz4frame.c third_party/lz4/lz4hc.c third_party/lz4/xxhash.c
ZSTD_SRCS := $(wildcard third_party/zstd/lib/common/*.c) $(wildcard third_party/zstd/lib/decompress/*.c)
XZ_SRCS := $(filter-out %_small.c %tablegen.c, \
           $(wildcard third_party/xz/liblzma/check/*.c) \
           $(wildcard third_party/xz/liblzma/common/*.c) \
           $(wildcard third_party/xz/liblzma/delta/*.c) $(wildcard third_party/xz/liblzma/lz/*.c) \
           $(wildcard third_party/xz/liblzma/lzma/*.c) $(wildcard third_party/xz/liblzma/rangecoder/*.c) \
           $(wildcard third_party/xz/liblzma/simple/*.c)) \
           third_party/xz/common/tuklib_cpucores.c third_party/xz/common/tuklib_physmem.c
ARGON_SRCS := third_party/argon2/src/argon2.c third_party/argon2/src/core.c \
              third_party/argon2/src/blake2/blake2b.c third_party/argon2/src/thread.c \
              third_party/argon2/src/encoding.c third_party/argon2/src/ref.c
SQLITE_SRCS := third_party/sqlite/sqlite3.c
UNARR_SRCS := third_party/unarr/common/conv.c third_party/unarr/common/crc32.c \
              third_party/unarr/common/stream.c third_party/unarr/common/unarr.c \
              third_party/unarr/rar/filter-rar.c third_party/unarr/rar/uncompress-rar.c \
              third_party/unarr/rar/huffman-rar.c third_party/unarr/rar/rar.c \
              third_party/unarr/rar/rarvm.c third_party/unarr/rar/parse-rar.c \
              third_party/unarr/tar/parse-tar.c third_party/unarr/tar/tar.c \
              third_party/unarr/zip/inflate.c third_party/unarr/zip/parse-zip.c \
              third_party/unarr/zip/uncompress-zip.c third_party/unarr/zip/zip.c \
              third_party/unarr/_7z/_7z.c \
              third_party/unarr/lzmasdk/CpuArch.c third_party/unarr/lzmasdk/Ppmd7.c \
              third_party/unarr/lzmasdk/Ppmd8.c third_party/unarr/lzmasdk/Ppmd7Dec.c \
              third_party/unarr/lzmasdk/Ppmd7aDec.c third_party/unarr/lzmasdk/Ppmd8Dec.c \
              third_party/unarr/lzmasdk/7zArcIn.c third_party/unarr/lzmasdk/7zBuf.c \
              third_party/unarr/lzmasdk/7zDec.c third_party/unarr/lzmasdk/7zStream.c \
              third_party/unarr/lzmasdk/Bcj2.c third_party/unarr/lzmasdk/Bra.c \
              third_party/unarr/lzmasdk/Bra86.c third_party/unarr/lzmasdk/Delta.c \
              third_party/unarr/lzmasdk/LzmaDec.c third_party/unarr/lzmasdk/Lzma2Dec.c

SRCS := src/main.c src/util.c src/part.c src/image.c src/archive.c src/ewf.c src/vss.c src/raid.c src/nbd_srv.c src/fuse_ops.c \
        src/fsmount.c src/engine.c src/carve.c src/export.c src/hash.c src/tui.c src/selftest.c \
        src/volfs.c src/bitlocker.c src/fs_ext.c src/fs_ntfs.c src/fs_apfs.c src/fs_dos.c src/fs_iso.c src/fs_zfs.c src/fs_btrfs.c src/fs_xfs.c src/fs_f2fs.c src/fs_minix.c src/fs_jfs.c src/fs_squash.c src/fs_hfs.c src/fs_udf.c src/fs_ufs.c src/fs_reiser.c src/fs_nilfs.c \
        src/kdev.c src/crypto.c src/vdisk.c src/aff.c src/luks.c src/lvm.c src/ldm.c src/unpack.c src/catalog.c
OBJS := $(SRCS:.c=.o) $(ZLIB_SRCS:.c=.o) $(BZ2_SRCS:.c=.o) $(LZ4_SRCS:.c=.o) $(ZSTD_SRCS:.c=.o) $(XZ_SRCS:.c=.o) \
        $(ARGON_SRCS:.c=.o) $(UNARR_SRCS:.c=.o) $(SQLITE_SRCS:.c=.o)

.PHONY: all headers-ok clean install self-test

all: headers-ok fallbackmounter

headers-ok:
	@printf '%s\n' \
		'#include <linux/fs.h>' \
		'#include <linux/fuse.h>' \
		'#include <linux/nbd.h>' \
		'#include <linux/dm-ioctl.h>' \
		'#include <linux/loop.h>' \
		'int main(void) { return 0; }' \
		| $(CC) -x c -fsyntax-only - >/dev/null 2>&1 || { \
		echo "Missing Linux kernel headers (linux/fuse.h, linux/nbd.h, linux/dm-ioctl.h)." >&2; \
		echo "Debian/Ubuntu: apt install build-essential linux-libc-dev" >&2; \
		echo "Fedora: dnf install gcc make kernel-headers" >&2; \
		echo "Alpine: apk add build-base linux-headers" >&2; \
		echo "Arch: pacman -S base-devel" >&2; \
		exit 1; }

fallbackmounter: $(OBJS)
	$(CC) $(LDFLAGS) -o $@ $(OBJS) $(LDLIBS)

src/%.o: src/%.c src/fm.h src/internal.h src/volfs.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ $<

third_party/%.o: third_party/%.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -Wno-unused-parameter -Wno-pedantic -c -o $@ $<

third_party/sqlite/sqlite3.o: third_party/sqlite/sqlite3.c
	$(CC) $(CPPFLAGS) -DSQLITE_OMIT_LOAD_EXTENSION -DSQLITE_THREADSAFE=1 -DSQLITE_DEFAULT_MEMSTATUS=0 $(CFLAGS) -w -c -o $@ $<

self-test: fallbackmounter
	./fallbackmounter --self-test

install: fallbackmounter
	@test -f share/pronom-binary-signature.xml || { echo "Missing share/pronom-binary-signature.xml — run ./make-bin.sh --pronom" >&2; exit 1; }
	install -d $(DESTDIR)$(BINDIR) $(DESTDIR)$(MANDIR) $(DESTDIR)$(SHAREDIR)
	install -m 0755 fallbackmounter $(DESTDIR)$(BINDIR)/fallbackmounter
	install -m 0644 man/fallbackmounter.1 $(DESTDIR)$(MANDIR)/fallbackmounter.1
	@if command -v gzip >/dev/null 2>&1; then \
		gzip -9nf $(DESTDIR)$(MANDIR)/fallbackmounter.1 || gzip -9f $(DESTDIR)$(MANDIR)/fallbackmounter.1; \
	else \
		echo "gzip not found; installed uncompressed man page"; \
	fi
	install -m 0644 share/pronom-binary-signature.xml $(DESTDIR)$(SHAREDIR)/pronom-binary-signature.xml
	install -m 0644 share/PRONOM-NOTICE $(DESTDIR)$(SHAREDIR)/PRONOM-NOTICE
	install -m 0644 LICENSE $(DESTDIR)$(SHAREDIR)/LICENSE
	install -m 0644 DISCLAIMER $(DESTDIR)$(SHAREDIR)/DISCLAIMER

clean:
	rm -f $(OBJS) fallbackmounter
