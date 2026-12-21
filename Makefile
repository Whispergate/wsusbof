ARCH     ?= x64

CFLAGS   := -DBOF -fno-jump-tables -Os -Wall -Isrc/common -Isrc/tds

# plain := (NOT ?=) — make's built-in CC=cc default would otherwise win
ifeq ($(ARCH),x64)
  CC     := x86_64-w64-mingw32-gcc
else ifeq ($(ARCH),x86)
  CC     := i686-w64-mingw32-gcc
endif

OBJ := wsusbof.$(ARCH).o

# MSYS GNU make strips TMP/TEMP/TMPDIR from recipe environments; native gcc
# then falls back to C:\WINDOWS for temps and dies on permissions.
# Re-export a project-local temp at recipe level.
BUILDTMP := $(CURDIR)/.tmp
$(shell mkdir -p $(BUILDTMP) 2>/dev/null)
XCC = TMP="$(BUILDTMP)" TEMP="$(BUILDTMP)" TMPDIR="$(BUILDTMP)" $(CC)

all: $(OBJ)

wsusbof.x64.o: src/bofs/wsusbof.c src/tds/tds.c src/tds/tds.h src/common/beacon.h
	$(XCC) $(CFLAGS) -c $< -o $@

wsusbof.x86.o: src/bofs/wsusbof.c src/tds/tds.c src/tds/tds.h src/common/beacon.h
	$(XCC) $(CFLAGS) -c $< -o $@

# Pre-deployment gate: no CRT symbols leaked, no .bss globals,
# relocations within the loader-safe set.
check: $(OBJ)
	@echo "--- symbol check (CRT leaks / .bss):"
	@objdump -t $(OBJ) | grep -E '^\S+\s+\S+\s+\S+\s+\S+\s+\.bss' && echo "!! .bss globals present" || echo "ok: no .bss"
	@objdump -t $(OBJ) | grep -E '__chkstk|__CRT|_malloc|_memset|_strlen' && echo "!! CRT symbols present" || echo "ok: no CRT symbols"
	@echo "--- relocations:"
	@objdump -r $(OBJ) | awk 'NR>2 {print $$2}' | sort | uniq -c

adaptix: $(OBJ)
	cp $(OBJ) adaptix/$(OBJ)

# native unit test (dev box only — never shipped): exercises sbuf/guid/b64/
# html-encode/hash_file against reference vectors, with stubbed Beacon+DFR.
unittest:
	TMP="$(BUILDTMP)" TEMP="$(BUILDTMP)" TMPDIR="$(BUILDTMP)" $(CC) -Isrc/common -Isrc/tds \
	    tests/test_step2.c -o .tmp/test_step2.exe -ladvapi32 -lbcrypt -lrpcrt4 -lsecur32 && \
	    .tmp/test_step2.exe

clean:
	rm -f wsusbof.x64.o wsusbof.x86.o adaptix/wsusbof.x64.o adaptix/wsusbof.x86.o .tmp/test_step2.exe test_payload.bin

.PHONY: all check adaptix unittest clean
