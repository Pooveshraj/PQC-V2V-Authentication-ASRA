# SCA-PQV2V protocol core and demo.
#   make OQS=/path/to/liboqs/install     (directory with include/ and lib/)
# OpenSSL 3 is found through pkg-config when available.
OQS     ?= /usr/local
CC      ?= cc
CFLAGS  ?= -O2 -Wall -Wextra -std=c11 -D_POSIX_C_SOURCE=200809L
SSL_CFLAGS := $(shell pkg-config --cflags openssl 2>/dev/null)
SSL_LIBS   := $(shell pkg-config --libs openssl 2>/dev/null || echo -lssl -lcrypto)
ifeq ($(shell uname -s),Darwin)
CFLAGS += -D_DARWIN_C_SOURCE
endif
CPPFLAGS += -Icore -I$(OQS)/include $(SSL_CFLAGS)
LDLIBS   += -L$(OQS)/lib -loqs $(SSL_LIBS) -lm -lpthread $(LDEXTRA)

CORE = core/tesla.c core/sender.c core/receiver.c core/selftest.c core/hybrid_kem.c

all: bin/demo

# two-board program (Linux), compiled exactly as used on the boards
link: bin/v2v_link

bin/v2v_link: twopi/v2v_link.c core/tesla.c core/tesla.h
	@mkdir -p bin
	$(CC) -O2 $(CPPFLAGS) -o $@ twopi/v2v_link.c core/tesla.c $(LDLIBS)

bin/demo: examples/demo.c $(CORE) core/sca_pqv2v.h core/tesla.h core/internal.h
	@mkdir -p bin
	$(CC) $(CFLAGS) $(CPPFLAGS) -o $@ examples/demo.c $(CORE) $(LDLIBS)

clean:
	rm -rf bin

.PHONY: all link clean
