# SPDX-License-Identifier: MIT
# Copyright (c) 2026 huilang-me
# Copyright (c) 2026 cfsm-agent-c contributors

CC ?= cc
MUSL_CC ?= musl-gcc
CFLAGS ?= -Os -g0 -s -std=gnu11 -fno-asynchronous-unwind-tables -fno-unwind-tables
LDFLAGS ?= -s

SRC := cfsm-agent.c
DYNAMIC := cf-probe
MUSL_BIN := cf-probe-musl
BEARSSL_DIR := bearssl
BEARSSL_LIB := $(BEARSSL_DIR)/build/libbearssl.a
BEARSSL_LIB_MUSL := $(BEARSSL_DIR)/build-musl/libbearssl.a
BEARSSL_CFLAGS := -I$(BEARSSL_DIR)/inc

HAS_MUSL := $(shell command -v $(MUSL_CC) 2>/dev/null)

.PHONY: all dynamic musl clean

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

$(DYNAMIC): $(SRC) $(BEARSSL_LIB)
	$(CC) $(CFLAGS) $(BEARSSL_CFLAGS) -Wall -Wextra -o $@ $(SRC) $(BEARSSL_LIB) -lm $(LDFLAGS)

$(MUSL_BIN): $(SRC) $(BEARSSL_LIB_MUSL)
	$(MUSL_CC) $(CFLAGS) $(BEARSSL_CFLAGS) -Wall -Wextra -static -o $@ $(SRC) $(BEARSSL_LIB_MUSL) -lm $(LDFLAGS)

dynamic: $(DYNAMIC)

musl: $(MUSL_BIN)

clean:
	rm -f $(DYNAMIC) $(MUSL_BIN)
	$(MAKE) -C $(BEARSSL_DIR) clean
	$(MAKE) -C $(BEARSSL_DIR) clean BUILD=build-musl
