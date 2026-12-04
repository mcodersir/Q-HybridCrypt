CC ?= cc
AR ?= ar
PKG_CONFIG ?= pkg-config
PREFIX ?= /usr/local
BUILD ?= build
CPPFLAGS += -Iinclude $(shell $(PKG_CONFIG) --cflags libcrypto)
CFLAGS ?= -O2
WARN = -std=c11 -Wall -Wextra -Wpedantic
CRYPTO_LIBS = $(shell $(PKG_CONFIG) --libs libcrypto)
LIB = $(BUILD)/libqhybridcrypt.a
CLI = $(BUILD)/qhc

.PHONY: all check-deps test sanitize bench example install clean
all: $(LIB) $(CLI)

check-deps:
	@$(PKG_CONFIG) --atleast-version=3.5.0 libcrypto || 		{ echo 'OpenSSL 3.5+ development files and pkg-config are required.' >&2; exit 1; }

$(BUILD):
	mkdir -p "$@"

$(BUILD)/qhybridcrypt.o: src/qhybridcrypt.c include/qhybridcrypt.h | check-deps $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN) -c "$<" -o "$@"

$(LIB): $(BUILD)/qhybridcrypt.o
	$(AR) rcs "$@" "$<"

$(CLI): src/cli.c $(LIB) include/qhybridcrypt.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN) $(LDFLAGS) "$<" "$(LIB)" $(CRYPTO_LIBS) $(LDLIBS) -o "$@"

$(BUILD)/test_qhc: tests/test_qhc.c $(LIB)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN) $(LDFLAGS) "$<" "$(LIB)" $(CRYPTO_LIBS) $(LDLIBS) -o "$@"

$(BUILD)/bench: tests/bench.c $(LIB)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN) $(LDFLAGS) "$<" "$(LIB)" $(CRYPTO_LIBS) $(LDLIBS) -o "$@"

$(BUILD)/example: examples/basic.c $(LIB)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN) $(LDFLAGS) "$<" "$(LIB)" $(CRYPTO_LIBS) $(LDLIBS) -o "$@"

test: $(CLI) $(BUILD)/test_qhc
	"$(BUILD)/test_qhc"
	sh tests/test_cli.sh "$(CLI)"

sanitize:
	$(MAKE) BUILD=build-sanitize CFLAGS='-O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -fno-pie' LDFLAGS='-no-pie' test

bench: $(BUILD)/bench
	"$(BUILD)/bench"

example: $(BUILD)/example
	"$(BUILD)/example"

install: all
	install -d "$(DESTDIR)$(PREFIX)/bin" "$(DESTDIR)$(PREFIX)/include" "$(DESTDIR)$(PREFIX)/lib"
	install -m 755 "$(CLI)" "$(DESTDIR)$(PREFIX)/bin/qhc"
	install -m 644 include/qhybridcrypt.h "$(DESTDIR)$(PREFIX)/include/"
	install -m 644 "$(LIB)" "$(DESTDIR)$(PREFIX)/lib/"

clean:
	rm -rf "$(BUILD)"
