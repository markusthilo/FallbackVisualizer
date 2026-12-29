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
	src/lib/bytes.c src/lib/hash.c src/lib/sql.c src/lib/lnk.c src/lib/cfb.c src/lib/xpress.c src/lib/regf.c src/lib/evtx.c src/lib/zip.c src/lib/markup.c
LIB_HDRS := src/include/fv.h $(wildcard src/lib/*.h)
LIB_OBJS := $(patsubst src/lib/%.c,$(BUILD)/%.o,$(LIB_SRCS))

MOD_NAMES := file-record directory symbolic-link volume ntfs-system-file nomedia-marker jpeg-image png-image exif \
	thumbnail-cache mpeg-audio pronom-carve unhashed-file read-error text-file hash-duplicate \
	keyword-hit extension-mismatch interesting-file hash-hit phone-hit card-hit iban-hit \
	entropy-high executable-file sha256-file
# Decoders that read SQLite databases or deflate streams link one more library.
SQLITE_MODS := chromium-history chromium-download chromium-search chromium-login chromium-autofill firefox-history firefox-bookmark firefox-download firefox-form browser-cookie safari-history android-sms android-call android-contact ios-sms ios-call whatsapp-message skype-message skype-call skype-transfer windows-activity sqlite-database
ZLIB_MODS := zip-archive office-document pdf-document encrypted-file
PLAIN_MODS := chromium-bookmark windows-shortcut jump-list prefetch recycle-bin \
	registry-hive registry-os-info registry-user-account registry-usb-device registry-autorun registry-service \
	registry-installed-program registry-network registry-userassist registry-recent-document registry-typed-entry \
	registry-mounted-device registry-program-run event-log event-record \
	email-message html-document torrent-file vcard-contact gps-location video-file gif-image webp-image bmp-image \
	crypto-wallet-hit filled-file
MOD_NAMES += $(PLAIN_MODS) $(SQLITE_MODS) $(ZLIB_MODS)
MOD_BINS := $(addprefix $(MODDIR)/fv-mod-,$(MOD_NAMES))
$(addprefix $(MODDIR)/fv-mod-,$(SQLITE_MODS)): MOD_LIBS := -lsqlite3
$(addprefix $(MODDIR)/fv-mod-,$(ZLIB_MODS)): MOD_LIBS := -lz
RUSTC ?= rustc
RUST_MODS := mac-hit
RUST_BINS := $(addprefix $(MODDIR)/fv-mod-,$(RUST_MODS))

PQ_CFLAGS := $(shell pkg-config --cflags libpq 2>/dev/null)
PQ_LIBS := $(shell pkg-config --libs libpq 2>/dev/null)
ifeq ($(PQ_LIBS),)
PQ_LIBS := -lpq
endif

.PHONY: all modules ingest process check install clean

all: modules process

modules: $(MOD_BINS) $(RUST_BINS)

ingest: $(BUILD)/fv-ingest

process: $(BUILD)/fv-process

$(BUILD)/%.o: src/lib/%.c $(LIB_HDRS)
	@mkdir -p $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ $<

$(BUILD)/libfv.a: $(LIB_OBJS)
	ar rcs $@ $(LIB_OBJS)

$(MODDIR)/fv-mod-%: src/modules/%.c $(BUILD)/libfv.a
	@mkdir -p $(MODDIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $< $(BUILD)/libfv.a $(LDFLAGS) $(MOD_LIBS) -lm

$(MODDIR)/fv-mod-mac-hit: src/modules/mac-hit.rs
	@mkdir -p $(MODDIR)
	$(RUSTC) -O -o $@ $<

$(BUILD)/fv-ingest: src/ingest/ingest.c $(BUILD)/libfv.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(PQ_CFLAGS) -o $@ src/ingest/ingest.c $(BUILD)/libfv.a $(PQ_LIBS) $(LDFLAGS)

$(BUILD)/fv-process: src/process/process.c $(BUILD)/libfv.a
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ src/process/process.c $(BUILD)/libfv.a $(LDFLAGS)

check: modules
	sh test/check.sh

install: modules ingest process
	install -d $(DESTDIR)$(BINDIR) $(DESTDIR)$(LIBDIR)/modules $(DESTDIR)$(LIBDIR)/fvweb \
		$(DESTDIR)$(SHAREDIR)/static $(DESTDIR)$(MANDIR)
	install -m 0755 $(BUILD)/fv-ingest $(DESTDIR)$(BINDIR)/fv-ingest
	install -m 0755 $(BUILD)/fv-process $(DESTDIR)$(BINDIR)/fv-process
	install -m 0755 $(MOD_BINS) $(RUST_BINS) $(DESTDIR)$(LIBDIR)/modules/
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
