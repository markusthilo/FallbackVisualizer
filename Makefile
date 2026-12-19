CC ?= gcc
CFLAGS ?= -std=c11 -Wall -Wextra -Wpedantic -O2 -D_POSIX_C_SOURCE=200809L -D_FILE_OFFSET_BITS=64
CPPFLAGS += -Isrc/include -Isrc/lib
LDFLAGS ?=

PREFIX ?= /usr/local
BINDIR := $(PREFIX)/bin
LIBDIR := $(PREFIX)/lib/fallbackvisualizer
SHAREDIR := $(PREFIX)/share/fallbackvisualizer

BUILD := build
MODDIR := $(BUILD)/modules

LIB_SRCS := src/lib/json.c src/lib/util.c src/lib/attrs.c src/lib/emit.c src/lib/walk.c src/lib/media.c src/lib/module.c
LIB_OBJS := $(patsubst src/lib/%.c,$(BUILD)/%.o,$(LIB_SRCS))

MOD_NAMES := file-record directory symbolic-link volume ntfs-system-file nomedia-marker jpeg-image png-image exif \
	thumbnail-cache mpeg-audio pronom-carve unhashed-file read-error
MOD_BINS := $(addprefix $(MODDIR)/fv-mod-,$(MOD_NAMES))

PQ_CFLAGS := $(shell pkg-config --cflags libpq 2>/dev/null)
PQ_LIBS := $(shell pkg-config --libs libpq 2>/dev/null)
ifeq ($(PQ_LIBS),)
PQ_LIBS := -lpq
endif

.PHONY: all modules ingest check install clean

all: modules

modules: $(MOD_BINS)

ingest: $(BUILD)/fv-ingest

$(BUILD)/%.o: src/lib/%.c
	@mkdir -p $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ $<

$(BUILD)/libfv.a: $(LIB_OBJS)
	ar rcs $@ $(LIB_OBJS)

$(MODDIR)/fv-mod-%: src/modules/%.c $(BUILD)/libfv.a
	@mkdir -p $(MODDIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $< $(BUILD)/libfv.a $(LDFLAGS)

$(BUILD)/fv-ingest: src/ingest/ingest.c $(BUILD)/libfv.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(PQ_CFLAGS) -o $@ src/ingest/ingest.c $(BUILD)/libfv.a $(PQ_LIBS) $(LDFLAGS)

check: modules
	sh test/check.sh

install: modules ingest
	install -d $(DESTDIR)$(BINDIR) $(DESTDIR)$(LIBDIR)/modules $(DESTDIR)$(LIBDIR)/fvweb \
		$(DESTDIR)$(SHAREDIR)/static
	install -m 0755 $(BUILD)/fv-ingest $(DESTDIR)$(BINDIR)/fv-ingest
	install -m 0755 $(MOD_BINS) $(DESTDIR)$(LIBDIR)/modules/
	install -m 0644 web/fvweb/*.py $(DESTDIR)$(LIBDIR)/fvweb/
	install -m 0644 web/static/* $(DESTDIR)$(SHAREDIR)/static/
	install -m 0644 sql/schema.sql $(DESTDIR)$(SHAREDIR)/schema.sql

clean:
	rm -rf $(BUILD)
