# SPDX-License-Identifier: MIT
# Copyright (c) 2026 huilang-me
# Copyright (c) 2026 cfsm-agent-c contributors

CC ?= cc
MUSL_CC ?= musl-gcc
MINGW_CC ?= x86_64-w64-mingw32-gcc
MINGW_AR ?= x86_64-w64-mingw32-ar
CROSS_CC ?= aarch64-linux-gnu-gcc
CROSS_AR ?= aarch64-linux-gnu-ar
CFLAGS ?= -Os -g0 -s -std=gnu11 -fno-asynchronous-unwind-tables -fno-unwind-tables
LDFLAGS ?= -s

SRC := cfsm-agent.c platform.c
HEADERS := platform.h
DYNAMIC := cf-probe
MUSL_BIN := cf-probe-musl
WIN_BIN := cf-probe.exe
ARM64_BIN := cf-probe-arm64
BEARSSL_DIR := bearssl
BEARSSL_LIB := $(BEARSSL_DIR)/build/libbearssl.a
BEARSSL_LIB_MUSL := $(BEARSSL_DIR)/build-musl/libbearssl.a
BEARSSL_LIB_WIN := $(BEARSSL_DIR)/build-mingw/libbearssl.a
BEARSSL_LIB_ARM64 := $(BEARSSL_DIR)/build-arm64/libbearssl.a
BEARSSL_CFLAGS := -I$(BEARSSL_DIR)/inc

HAS_MUSL := $(shell command -v $(MUSL_CC) 2>/dev/null)

.PHONY: all dynamic musl macos freebsd windows linux-arm64 clean

ifeq ($(HAS_MUSL),)
all: $(DYNAMIC)
	@echo "musl-gcc not found; built dynamic binary. Run 'make musl' after installing musl-tools for <1MB RSS."
else
all: $(MUSL_BIN)
endif

$(BEARSSL_LIB):
	$(MAKE) -C $(BEARSSL_DIR) lib

$(BEARSSL_LIB_MUSL):
	$(MAKE) -C $(BEARSSL_DIR) lib BUILD=build-musl CC=$(MUSL_CC)

$(BEARSSL_LIB_WIN):
	$(MAKE) -C $(BEARSSL_DIR) lib BUILD=build-mingw CC=$(MINGW_CC) AR=$(MINGW_AR)

$(BEARSSL_LIB_ARM64):
	$(MAKE) -C $(BEARSSL_DIR) lib BUILD=build-arm64 CC=$(CROSS_CC) AR=$(CROSS_AR)

$(DYNAMIC): $(SRC) $(HEADERS) $(BEARSSL_LIB)
	$(CC) $(CFLAGS) $(BEARSSL_CFLAGS) -Wall -Wextra -o $@ $(SRC) $(BEARSSL_LIB) -lm $(LDFLAGS)

$(MUSL_BIN): $(SRC) $(HEADERS) $(BEARSSL_LIB_MUSL)
	$(MUSL_CC) $(CFLAGS) $(BEARSSL_CFLAGS) -Wall -Wextra -static -o $@ $(SRC) $(BEARSSL_LIB_MUSL) -lm $(LDFLAGS)

$(WIN_BIN): $(SRC) $(HEADERS) $(BEARSSL_LIB_WIN)
	$(MINGW_CC) $(CFLAGS) $(BEARSSL_CFLAGS) -Wall -Wextra -o $@ $(SRC) $(BEARSSL_LIB_WIN) \
		-lws2_32 -liphlpapi -lbcrypt -lpsapi -lm $(LDFLAGS)

$(ARM64_BIN): $(SRC) $(HEADERS) $(BEARSSL_LIB_ARM64)
	$(CROSS_CC) $(CFLAGS) $(BEARSSL_CFLAGS) -Wall -Wextra -o $@ $(SRC) $(BEARSSL_LIB_ARM64) -lm $(LDFLAGS)

dynamic: $(DYNAMIC)

musl: $(MUSL_BIN)

macos freebsd: dynamic

windows: $(WIN_BIN)

linux-arm64: $(ARM64_BIN)

clean:
	rm -f $(DYNAMIC) $(MUSL_BIN) $(WIN_BIN) $(ARM64_BIN)
	$(MAKE) -C $(BEARSSL_DIR) clean
	$(MAKE) -C $(BEARSSL_DIR) clean BUILD=build-musl
	$(MAKE) -C $(BEARSSL_DIR) clean BUILD=build-mingw
	$(MAKE) -C $(BEARSSL_DIR) clean BUILD=build-arm64
