CC ?= gcc
CFLAGS ?= -std=c11 -Wall -Wextra -Wpedantic -O2 -D_POSIX_C_SOURCE=200809L -D_FILE_OFFSET_BITS=64
CPPFLAGS += -Isrc/include -Isrc/lib
LDFLAGS ?=

PREFIX ?= /usr/local
BINDIR := $(PREFIX)/bin
LIBDIR := $(PREFIX)/lib/fallbackvisualizer
SHAREDIR := $(PREFIX)/share/fallbackvisualizer
MANDIR := $(PREFIX)/share/man/man1

BUILD := build
MODDIR := $(BUILD)/modules

LIB_SRCS := src/lib/json.c src/lib/util.c src/lib/attrs.c src/lib/emit.c src/lib/walk.c src/lib/media.c src/lib/module.c src/lib/work.c \
	src/lib/bytes.c src/lib/hash.c src/lib/sql.c src/lib/lnk.c src/lib/cfb.c src/lib/xpress.c src/lib/regf.c src/lib/evtx.c src/lib/zip.c src/lib/markup.c \
	src/lib/categories.c
LIB_HDRS := src/include/fv.h $(wildcard src/lib/*.h)
LIB_OBJS := $(patsubst src/lib/%.c,$(BUILD)/%.o,$(LIB_SRCS))

MOD_NAMES := file-record directory symbolic-link volume ntfs-system-file nomedia-marker jpeg-image png-image exif \
	thumbnail-cache mpeg-audio pronom-carve unhashed-file read-error text-file hash-duplicate \
	keyword-hit extension-mismatch interesting-file hash-hit phone-hit card-hit iban-hit \
	entropy-high executable-file sha256-file sha512-file money-hit strings-file ocr-text \
	mac-hit edonkey-file language-file
# Decoders that read SQLite databases or deflate streams link one more library.
SQLITE_MODS := chromium-history chromium-download chromium-search chromium-login chromium-autofill firefox-history firefox-bookmark firefox-download firefox-form browser-cookie safari-history android-sms android-call android-contact ios-sms ios-call whatsapp-message skype-message skype-call skype-transfer windows-activity sqlite-database telegram-message
ZLIB_MODS := zip-archive office-document pdf-document encrypted-file
PLAIN_MODS := chromium-bookmark windows-shortcut jump-list prefetch recycle-bin \
	registry-hive registry-os-info registry-user-account registry-usb-device registry-autorun registry-service \
	registry-installed-program registry-network registry-userassist registry-recent-document registry-typed-entry \
	registry-mounted-device registry-program-run event-log event-record \
	email-message html-document torrent-file vcard-contact gps-location video-file gif-image webp-image bmp-image \
	crypto-wallet-hit filled-file registry-shellbag registry-shimcache usn-journal plist-file emule-known \
	ares-share pst-mailbox video-thumb
IMAGE_MODS := image-hash
UFDR_MODS := ufdr-chat ufdr-instant-message ufdr-sms ufdr-mms ufdr-call ufdr-contact ufdr-email \
	ufdr-location ufdr-journey ufdr-cookie ufdr-password ufdr-user-account ufdr-installed-app \
	ufdr-wireless ufdr-calendar ufdr-search ufdr-notification ufdr-device-info ufdr-note \
	ufdr-visited-page ufdr-bookmark ufdr-log ufdr-bluetooth ufdr-cell-tower ufdr-app-usage \
	ufdr-social ufdr-file-upload ufdr-file-download ufdr-device-event ufdr-device-connectivity
MOD_NAMES += $(PLAIN_MODS) $(SQLITE_MODS) $(ZLIB_MODS) $(IMAGE_MODS) $(UFDR_MODS)
MOD_BINS := $(addprefix $(MODDIR)/fv-mod-,$(MOD_NAMES))
$(addprefix $(MODDIR)/fv-mod-,$(SQLITE_MODS)): MOD_LIBS := -lsqlite3
$(addprefix $(MODDIR)/fv-mod-,$(ZLIB_MODS)): MOD_LIBS := -lz
JPEG_CFLAGS := $(shell pkg-config --cflags libjpeg libpng 2>/dev/null)
JPEG_LIBS := $(shell pkg-config --libs libjpeg libpng 2>/dev/null)
ifeq ($(JPEG_LIBS),)
JPEG_LIBS := -ljpeg -lpng
endif
$(MODDIR)/fv-mod-image-hash: CFLAGS += $(JPEG_CFLAGS)
$(MODDIR)/fv-mod-image-hash: MOD_LIBS := $(JPEG_LIBS)
PFF_LIBS := $(shell pkg-config --libs libpff 2>/dev/null)
ifneq ($(PFF_LIBS),)
$(MODDIR)/fv-mod-pst-mailbox: CFLAGS += -DFV_HAVE_LIBPFF $(shell pkg-config --cflags libpff 2>/dev/null)
$(MODDIR)/fv-mod-pst-mailbox: MOD_LIBS := $(PFF_LIBS)
endif

PQ_CFLAGS := $(shell pkg-config --cflags libpq 2>/dev/null)
PQ_LIBS := $(shell pkg-config --libs libpq 2>/dev/null)
ifeq ($(PQ_LIBS),)
PQ_LIBS := -lpq
endif

NVCC ?= nvcc
GPU_BIN := $(BUILD)/fv-hash-gpu

VENDOR := vendor/fallbackmounter
EXPORT_BIN := $(BUILD)/fv-export

EXPAND_BIN := $(BUILD)/fv-expand
UFDR_BIN := $(BUILD)/fv-ufdr

.PHONY: all modules ingest process export expand ufdr gpu check install clean

all: modules process export expand ufdr gpu

modules: $(MOD_BINS)

ingest: $(BUILD)/fv-ingest

process: $(BUILD)/fv-process

export: $(EXPORT_BIN)

expand: $(EXPAND_BIN)

ufdr: $(UFDR_BIN)

gpu:
	@mkdir -p $(BUILD)
	@if command -v $(NVCC) >/dev/null 2>&1; then \
		$(NVCC) -O2 -o $(GPU_BIN) src/gpu/hash.cu; \
	else \
		echo "nvcc not found; GPU hasher is built in the container image"; \
	fi

$(BUILD)/%.o: src/lib/%.c $(LIB_HDRS)
	@mkdir -p $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ $<

$(BUILD)/libfv.a: $(LIB_OBJS)
	ar rcs $@ $(LIB_OBJS)

$(MODDIR)/fv-mod-ufdr-%: src/modules/ufdr-decoded.c $(BUILD)/libfv.a
	@mkdir -p $(MODDIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ src/modules/ufdr-decoded.c $(BUILD)/libfv.a $(LDFLAGS) -lm

$(MODDIR)/fv-mod-%: src/modules/%.c $(BUILD)/libfv.a
	@mkdir -p $(MODDIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $< $(BUILD)/libfv.a $(LDFLAGS) $(MOD_LIBS) -lm

$(BUILD)/fv-ingest: src/ingest/ingest.c $(BUILD)/libfv.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(PQ_CFLAGS) -o $@ src/ingest/ingest.c $(BUILD)/libfv.a $(PQ_LIBS) $(LDFLAGS)

$(BUILD)/fv-process: src/process/process.c $(BUILD)/libfv.a
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ src/process/process.c $(BUILD)/libfv.a $(LDFLAGS)

UNARR := vendor/fallbackmounter/third_party/unarr
UNARR_SRCS := $(UNARR)/common/conv.c $(UNARR)/common/crc32.c $(UNARR)/common/stream.c $(UNARR)/common/unarr.c \
	$(UNARR)/rar/filter-rar.c $(UNARR)/rar/uncompress-rar.c $(UNARR)/rar/huffman-rar.c $(UNARR)/rar/rar.c \
	$(UNARR)/rar/rarvm.c $(UNARR)/rar/parse-rar.c $(UNARR)/tar/parse-tar.c $(UNARR)/tar/tar.c \
	$(UNARR)/zip/inflate.c $(UNARR)/zip/parse-zip.c $(UNARR)/zip/uncompress-zip.c $(UNARR)/zip/zip.c \
	$(UNARR)/_7z/_7z.c $(UNARR)/lzmasdk/CpuArch.c $(UNARR)/lzmasdk/Ppmd7.c $(UNARR)/lzmasdk/Ppmd8.c \
	$(UNARR)/lzmasdk/Ppmd7Dec.c $(UNARR)/lzmasdk/Ppmd7aDec.c $(UNARR)/lzmasdk/Ppmd8Dec.c \
	$(UNARR)/lzmasdk/7zArcIn.c $(UNARR)/lzmasdk/7zBuf.c $(UNARR)/lzmasdk/7zDec.c $(UNARR)/lzmasdk/7zStream.c \
	$(UNARR)/lzmasdk/Bcj2.c $(UNARR)/lzmasdk/Bra.c $(UNARR)/lzmasdk/Bra86.c $(UNARR)/lzmasdk/Delta.c \
	$(UNARR)/lzmasdk/LzmaDec.c $(UNARR)/lzmasdk/Lzma2Dec.c
UNARR_OBJS := $(patsubst $(UNARR)/%.c,$(BUILD)/unarr/%.o,$(UNARR_SRCS))

$(BUILD)/unarr/%.o: $(UNARR)/%.c
	@mkdir -p $(dir $@)
	$(CC) -I$(UNARR) -I$(UNARR)/common -I$(UNARR)/lzmasdk -I$(UNARR)/_7z \
		-DHAVE_7Z -DZ7_PPMD_SUPPORT -D_7ZIP_ST -std=c11 -O2 -c -o $@ $<

$(EXPAND_BIN): src/process/expand.c $(BUILD)/libfv.a $(UNARR_OBJS)
	$(CC) $(CPPFLAGS) -I$(UNARR) $(CFLAGS) -o $@ src/process/expand.c $(BUILD)/libfv.a $(UNARR_OBJS) $(LDFLAGS) -lz

$(UFDR_BIN): src/process/ufdr.c $(BUILD)/libfv.a
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ src/process/ufdr.c $(BUILD)/libfv.a $(LDFLAGS) -lz

$(EXPORT_BIN): $(VENDOR)/Makefile $(VENDOR)/src/main.c $(VENDOR)/share/pronom-binary-signature.xml
	$(MAKE) -C $(VENDOR) STATIC=0
	@mkdir -p $(BUILD)
	cp $(VENDOR)/fallbackmounter $@

check: modules expand ufdr
	sh test/check.sh

install: modules ingest process export expand ufdr gpu
	install -d $(DESTDIR)$(BINDIR) $(DESTDIR)$(LIBDIR)/modules $(DESTDIR)$(LIBDIR)/fvweb \
		$(DESTDIR)$(SHAREDIR)/static $(DESTDIR)$(MANDIR)
	install -m 0755 $(BUILD)/fv-ingest $(DESTDIR)$(BINDIR)/fv-ingest
	install -m 0755 $(BUILD)/fv-process $(DESTDIR)$(BINDIR)/fv-process
	install -m 0755 $(EXPORT_BIN) $(DESTDIR)$(BINDIR)/fv-export
	install -m 0755 $(EXPAND_BIN) $(DESTDIR)$(BINDIR)/fv-expand
	install -m 0755 $(UFDR_BIN) $(DESTDIR)$(BINDIR)/fv-ufdr
	install -m 0755 scripts/gpu-check.sh $(DESTDIR)$(BINDIR)/fv-gpu-check
	@if [ -x $(GPU_BIN) ]; then install -m 0755 $(GPU_BIN) $(DESTDIR)$(BINDIR)/fv-hash-gpu; fi
	install -m 0644 $(VENDOR)/share/pronom-binary-signature.xml $(DESTDIR)$(SHAREDIR)/pronom-binary-signature.xml
	install -m 0644 $(VENDOR)/share/PRONOM-NOTICE $(DESTDIR)$(SHAREDIR)/PRONOM-NOTICE
	install -m 0755 $(MOD_BINS) $(DESTDIR)$(LIBDIR)/modules/
	install -m 0644 web/fvweb/*.py $(DESTDIR)$(LIBDIR)/fvweb/
	install -m 0755 fallbackvis $(DESTDIR)$(BINDIR)/fallbackvis
	install -m 0755 fallbackproc $(DESTDIR)$(BINDIR)/fallbackproc
	install -m 0644 scripts/fallback-common.sh $(DESTDIR)$(SHAREDIR)/fallback-common.sh
	install -m 0644 web/static/* $(DESTDIR)$(SHAREDIR)/static/
	install -m 0644 sql/schema.sql $(DESTDIR)$(SHAREDIR)/schema.sql
	install -m 0644 man/man1/fallbackproc.1 $(DESTDIR)$(MANDIR)/fallbackproc.1
	install -m 0644 man/man1/fallbackvis.1 $(DESTDIR)$(MANDIR)/fallbackvis.1
	install -m 0644 LICENSE $(DESTDIR)$(SHAREDIR)/LICENSE
	install -m 0644 DISCLAIMER $(DESTDIR)$(SHAREDIR)/DISCLAIMER

clean:
	rm -rf $(BUILD)
	$(MAKE) -C $(VENDOR) clean
