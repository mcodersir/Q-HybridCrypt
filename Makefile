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
OBJECTS = $(BUILD)/qhybridcrypt.o $(BUILD)/xwing.o
ifeq ($(OS),Windows_NT)
EXE = .exe
SHARED = $(BUILD)/qhybridcrypt.dll
FILE_SRC = src/file_win.c
CLI_FLAGS = -municode -ladvapi32
PIC =
else
SHARED = $(BUILD)/libqhybridcrypt.so
FILE_SRC = src/file_posix.c
PIC = -fPIC
endif
CLI = $(BUILD)/qhc$(EXE)

.PHONY: all check-deps test test-bindings sanitize bench bench-compare example install clean
all: $(LIB) $(SHARED) $(CLI)

check-deps:
	@$(PKG_CONFIG) --atleast-version=3.5.0 libcrypto || 		{ echo 'OpenSSL 3.5+ development files and pkg-config are required.' >&2; exit 1; }

$(BUILD):
	mkdir -p "$@"

$(BUILD)/%.o: src/%.c src/xwing.h include/qhybridcrypt.h | check-deps $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN) $(PIC) -c "$<" -o "$@"

$(LIB): $(OBJECTS)
	$(AR) rcs "$@" $^

ifeq ($(OS),Windows_NT)
$(BUILD)/qhybridcrypt.def: src/exports.map | $(BUILD)
	{ printf 'EXPORTS\n'; sed -n 's/^ *\(qhc_[a-z_]*\);$$/\1/p' "$<"; } > "$@"

$(SHARED): $(OBJECTS) $(BUILD)/qhybridcrypt.def
	$(CC) -shared $(LDFLAGS) -Wl,--out-implib,$(BUILD)/libqhybridcrypt.dll.a -o "$@" $^ $(CRYPTO_LIBS) $(LDLIBS)
else
$(SHARED): $(OBJECTS) src/exports.map
	$(CC) -shared $(LDFLAGS) -Wl,--version-script=src/exports.map,-z,defs -o "$@" $(OBJECTS) $(CRYPTO_LIBS) $(LDLIBS)
endif

$(CLI): src/cli.c $(FILE_SRC) src/cli_file.h $(LIB) include/qhybridcrypt.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN) $(LDFLAGS) "$<" "$(FILE_SRC)" "$(LIB)" $(CRYPTO_LIBS) $(CLI_FLAGS) $(LDLIBS) -o "$@"

$(BUILD)/test_qhc$(EXE): tests/test_qhc.c $(LIB)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN) $(LDFLAGS) "$<" "$(LIB)" $(CRYPTO_LIBS) $(LDLIBS) -o "$@"

$(BUILD)/test_xwing$(EXE): tests/test_xwing.c src/xwing.h $(LIB)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN) $(LDFLAGS) "$<" "$(LIB)" $(CRYPTO_LIBS) $(LDLIBS) -o "$@"

$(BUILD)/bench$(EXE): tests/bench.c $(LIB)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN) $(LDFLAGS) "$<" "$(LIB)" $(CRYPTO_LIBS) $(LDLIBS) -o "$@"

$(BUILD)/bench-compare: tests/bench.c $(LIB)
	$(PKG_CONFIG) --exists libsodium
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN) $(LDFLAGS) -DBENCH_SODIUM \
		$$($(PKG_CONFIG) --cflags libsodium) "$<" "$(LIB)" $(CRYPTO_LIBS) \
		$$($(PKG_CONFIG) --libs libsodium) $(LDLIBS) -o "$@"

$(BUILD)/example$(EXE): examples/basic.c $(LIB)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN) $(LDFLAGS) "$<" "$(LIB)" $(CRYPTO_LIBS) $(LDLIBS) -o "$@"

test: $(CLI) $(BUILD)/test_qhc$(EXE) $(BUILD)/test_xwing$(EXE)
	"$(BUILD)/test_qhc$(EXE)"
	"$(BUILD)/test_xwing$(EXE)"
	sh tests/test_cli.sh "$(CLI)"

test-bindings: all
	sh tests/test_bindings.sh "$(BUILD)"

sanitize:
	$(MAKE) BUILD=build-sanitize CFLAGS='-O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -fno-pie' LDFLAGS='-no-pie' test

bench: $(BUILD)/bench$(EXE)
	"$(BUILD)/bench$(EXE)"

bench-compare: $(BUILD)/bench-compare
	"$(BUILD)/bench-compare"

example: $(BUILD)/example$(EXE)
	"$(BUILD)/example$(EXE)"

install: all
	install -d "$(DESTDIR)$(PREFIX)/bin" "$(DESTDIR)$(PREFIX)/include" "$(DESTDIR)$(PREFIX)/lib"
	install -m 755 "$(CLI)" "$(DESTDIR)$(PREFIX)/bin/qhc$(EXE)"
	install -m 644 include/qhybridcrypt.h "$(DESTDIR)$(PREFIX)/include/"
	install -m 755 "$(SHARED)" "$(DESTDIR)$(PREFIX)/lib/"
	install -m 644 "$(LIB)" "$(DESTDIR)$(PREFIX)/lib/"

clean:
	rm -rf "$(BUILD)"
