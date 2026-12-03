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

HAS_MUSL := $(shell command -v $(MUSL_CC) 2>/dev/null)

.PHONY: all dynamic musl clean

ifeq ($(HAS_MUSL),)
all: $(DYNAMIC)
	@echo "musl-gcc not found; built dynamic binary. Run 'make musl' after installing musl-tools for <1MB RSS."
else
all: $(MUSL_BIN)
endif

$(DYNAMIC): $(SRC)
	$(CC) $(CFLAGS) -Wall -Wextra -o $@ $(SRC) -lm $(LDFLAGS)

$(MUSL_BIN): $(SRC)
	$(MUSL_CC) $(CFLAGS) -Wall -Wextra -static -o $@ $(SRC) -lm $(LDFLAGS)

dynamic: $(DYNAMIC)

musl: $(MUSL_BIN)

clean:
	rm -f $(DYNAMIC) $(MUSL_BIN)
