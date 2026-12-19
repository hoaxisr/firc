# tunvless — a TUN device with a VLESS outbound.
#
#   make                    build out/tunvless (fetches and builds wolfSSL on first run)
#   make test               unit and crypto tests (no root, no network)
#   make e2e                tunnel tests in network namespaces (root, iproute2, python3)
#   make interop            against real Xray-core / sing-box (XRAY=, SINGBOX=; skipped without)
#   make speed              Hysteria2 speed against Xray's own client on a netem line (XRAY=; about 95 min)
#   make install            DESTDIR, PREFIX (default /usr/local)
#
# Cross builds take the toolchain from the environment, e.g.
#   make CC=mipsel-openwrt-linux-gnu-gcc AR=mipsel-openwrt-linux-gnu-ar
# The Entware package is built this way by the Entware SDK (tools/ci/entware-package/Makefile).

VERSION     ?= dev
O           ?= out
CC          ?= cc
HOSTCC      ?= cc
AR          ?= ar
CFLAGS      ?= -O2
LDFLAGS     ?=
WOLFSSL_SRC ?= third_party/wolfssl
ZLIB_SRC    ?= third_party/zlib
BROTLI_SRC  ?= third_party/brotli
ZSTD_SRC    ?= third_party/zstd
NGTCP2_SRC  ?= third_party/ngtcp2

INC      := -I../backend-c/include -Isrc/lib -Isrc/tunnel -Isrc/proto/vless -Isrc/proto/transport -Isrc/proto/tls -Isrc/desync -Isrc -Isrc/proto
CFLAGS_EXTRA ?=
WARN     := -Wall -Wextra $(CFLAGS_EXTRA)
PREFIXMAP := -ffile-prefix-map=$(CURDIR)/=
ALL_CFLAGS = $(CFLAGS) $(WARN) $(INC) $(PREFIXMAP) -ffunction-sections -fdata-sections
DEFS     := -DTUNVLESS_VERSION='"$(VERSION)"'

TUNNEL_SRC    := src/tunnel/tun.c src/tunnel/stack.c src/tunnel/rawrelay.c src/tunnel/ibhs.c src/tunnel/rtx.c src/tunnel/ifcfg.c src/tunnel/pool.c src/tunnel/nodes.c src/control.c src/ctlmap.c
VLESS_SRC     := src/proto/svcurl.c src/proto/svcget.c src/proto/vless/vldial.c src/proto/vless/client.c src/proto/vless/vless_proto.c src/proto/vless/vlink.c \
                 src/proto/vless/vision.c src/proto/vless/sublink.c src/proto/vless/hy2link.c src/proto/vless/ttlink.c src/proto/vless/ttdial.c src/proto/vless/sub.c src/proto/transport/fmask.c
TRANSPORT_SRC := src/proto/transport/transport.c src/proto/transport/trdial.c src/proto/transport/sockmark.c \
                 src/proto/transport/trsec.c src/proto/transport/trgrpc.c src/proto/transport/trxhttp.c \
                 src/proto/transport/trupgrade.c src/proto/transport/trws.c src/proto/transport/trpath.c \
                 src/proto/transport/trvenc.c src/proto/transport/xhopts.c src/proto/transport/xhreq.c \
                 src/proto/transport/xconn.c src/proto/transport/trxmux.c src/proto/transport/xmux.c \
                 src/proto/transport/fmlink.c src/proto/transport/fmfrag.c src/proto/transport/fmhc.c \
                 src/proto/transport/fmsd.c src/proto/transport/fmsdtab.c src/lib/gorand.c
TLS_SRC       := src/proto/tls/tls13.c src/proto/tls/certverify.c src/proto/tls/reality.c \
                 src/proto/tls/h2.c src/proto/tls/h2wire.c src/proto/tls/h2mux.c src/proto/tls/hpack.c src/proto/tls/ech.c \
                 src/proto/tls/roots.c
LIB_SRC       := src/lib/osrand.c src/lib/tscratch.c src/lib/portpick.c src/lib/ckcode.c
REGDOMAIN_SRC := ../backend-c/src/autolist/regdomain.c
# The one file that sees wolfSSL headers: built with the library's own flags.
CRYPTO_SRC    := src/lib/scrypto.c
DESYNC_PROD   := src/desync/dsydial.c src/desync/dsymem.c src/desync/dsypolicy.c src/desync/dsypolicy_io.c src/desync/dsypolicy_rt.c src/desync/dsyadapter_d1.c src/desync/dsycat.c src/desync/dsydsm.c src/desync/dsyflow.c src/desync/dsyframe.c src/desync/dsyplan.c src/desync/dsyhello.c src/desync/dsygolden.c src/desync/dsyblob.c src/desync/dsyquic.c src/desync/dsyqhdr.c src/desync/dsyqgold.c src/desync/dsyqplay.c src/desync/dsylprobe.c src/desync/dsylearn.c
# Desync2 bootstrap (PR-4/5 S1): registry/FD read + JSON-free PR-1 snapshot
# decoder/IR/limits/metadata/errors/requirements/D1 provider.  No cJSON,
# libyaml or strategy compiler enters tunvless.
DESYNC2_BOOT_SRC := src/desync2/d2io.c src/desync2/d2registry.c
DESYNC2_POOL_SRC := src/desync2/d2pool.c
DESYNC2_FLIGHT_SRC := src/desync2/d2flight.c
DESYNC2_ENGINE_SRC := src/desync2/d2engine.c
# PR-5 S7 raw core (runtime probe, pure raw plan/frames, repair/fixation,
# send scheduler, lease lifecycle).  S8 wires d2caps into d2boot startup
# probing and d2raw into d2engine/d2dial; both are part of the production
# DESYNC2_CORE_SRC link (non-Linux builds use the clean ENOSYS stubs).
DESYNC2_CAPS_SRC := src/desync2/d2caps.c
DESYNC2_RAW_SRC := src/desync2/d2raw.c
DESYNC2_POLICY_SRC := src/desync2/d2policy_adapter.c src/desync2/d2probe.c
DESYNC2_CORE_SRC := $(DESYNC2_POOL_SRC) $(DESYNC2_FLIGHT_SRC) $(DESYNC2_ENGINE_SRC) $(DESYNC2_CAPS_SRC) $(DESYNC2_RAW_SRC)
DESYNC2_D2BOOT_SRC := src/desync2/d2boot.c
DESYNC2_DIAL_SRC := src/desync2/d2dial.c
PR1_JSONFREE_SRC := \
    ../backend-c/src/strategy/strategy_error.c \
    ../backend-c/src/strategy/requirements.c \
    ../backend-c/src/strategy/limits.c \
    ../backend-c/src/strategy/metadata.c \
    ../backend-c/src/strategy/ir.c \
    ../backend-c/src/strategy/snapshot.c \
    ../backend-c/src/strategy/d1_provider.c \
    ../backend-c/src/crypto/sha256.c \
    ../backend-c/src/util/utf8.c \
    ../backend-c/src/util/err.c
# Generated Desync1 descriptor table from the real D1 sources (no D1 content).
D2_D1_GEN_SRC := ../backend-c/tools/gen_d1_descriptors.c ../backend-c/src/strategy/d1_fingerprint.c \
    ../backend-c/src/crypto/sha256.c src/desync/dsygolden.c src/desync/dsyqgold.c \
    src/desync/dsyblob.c src/desync/dsyhello.c
D2_D1_GEN := $(O)/gen/gen_d1_descriptors
D2_D1_DESC_SRC := $(O)/gen/d1_descriptors.c
D2_D1_GEN_CFLAGS := -std=c11 -O2 -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Wformat=2 \
    -Wundef -Wstrict-prototypes -Wmissing-prototypes -I../backend-c/include \
    -I../backend-c/src/strategy -Isrc/desync
SRC           := src/main.c src/ctlnodes.c src/ctlinb.c $(TUNNEL_SRC) $(VLESS_SRC) $(TRANSPORT_SRC) $(TLS_SRC) $(LIB_SRC) $(DESYNC_PROD) $(DESYNC2_BOOT_SRC) $(DESYNC2_CORE_SRC) $(DESYNC2_POLICY_SRC) $(DESYNC2_D2BOOT_SRC) $(DESYNC2_DIAL_SRC) $(PR1_JSONFREE_SRC) $(D2_D1_DESC_SRC) $(REGDOMAIN_SRC)
HDR           := $(wildcard src/*/*.h src/proto/*/*.h)

WOLFSSL_LIB   := $(O)/wolfssl/libwolfssl.a
WOLFSSL_FLAGS  = $(shell cat $(WOLFSSL_LIB).cflags 2>/dev/null)
ZLIB_LIB      := $(O)/zlib/libz.a
BROTLI_LIB    := $(O)/brotli/libbrotlidec.a
ZSTD_LIB      := $(O)/zstd/libzstd.a
CERTZIP_LIBS  := $(ZLIB_LIB) $(BROTLI_LIB) $(ZSTD_LIB)
NGTCP2_LIB    := $(O)/ngtcp2/libngtcp2.a
CERTZIP_FLAGS  = $(foreach l,$(CERTZIP_LIBS),$(shell cat $(l).cflags 2>/dev/null))

.PHONY: all fetch test unit-test crypto-test e2e desync2-e2e desync2-raw-e2e desync2-boot-test interop speed install clean distclean

all: $(O)/tunvless

fetch: $(WOLFSSL_SRC)/wolfssl/wolfcrypt/settings.h $(ZLIB_SRC)/.steer-zlib $(BROTLI_SRC)/.steer-brotli $(ZSTD_SRC)/.steer-zstd $(NGTCP2_SRC)/.steer-ngtcp2

$(WOLFSSL_SRC)/wolfssl/wolfcrypt/settings.h:
	sh build/wolfssl/fetch.sh $(WOLFSSL_SRC)

$(ZLIB_SRC)/.steer-zlib: build/zlib/fetch.sh
	sh build/zlib/fetch.sh $(ZLIB_SRC)

$(BROTLI_SRC)/.steer-brotli: build/brotli/fetch.sh
	sh build/brotli/fetch.sh $(BROTLI_SRC)

$(ZSTD_SRC)/.steer-zstd: build/zstd/fetch.sh
	sh build/zstd/fetch.sh $(ZSTD_SRC)

$(NGTCP2_SRC)/.steer-ngtcp2: build/ngtcp2/fetch.sh
	sh build/ngtcp2/fetch.sh $(NGTCP2_SRC)

LIB_ENV = CC="$(CC)" AR="$(AR)" CFLAGS="$(CFLAGS) $(PREFIXMAP) -ffunction-sections -fdata-sections"

$(ZLIB_LIB): $(ZLIB_SRC)/.steer-zlib build/zlib/build.sh build/archive.sh FORCE
	@$(LIB_ENV) sh build/zlib/build.sh $(ZLIB_SRC) $@

$(BROTLI_LIB): $(BROTLI_SRC)/.steer-brotli build/brotli/build.sh build/archive.sh FORCE
	@$(LIB_ENV) sh build/brotli/build.sh $(BROTLI_SRC) $@

$(ZSTD_LIB): $(ZSTD_SRC)/.steer-zstd build/zstd/build.sh build/archive.sh FORCE
	@$(LIB_ENV) sh build/zstd/build.sh $(ZSTD_SRC) $@

$(NGTCP2_LIB): $(NGTCP2_SRC)/.steer-ngtcp2 build/ngtcp2/build.sh build/archive.sh $(WOLFSSL_LIB) FORCE
	@$(LIB_ENV) FIRC_CFLAGS="$(WARN)" sh build/ngtcp2/build.sh $(NGTCP2_SRC) $@ $(WOLFSSL_LIB)

$(O)/certzip.o: src/lib/certzip.c src/lib/certzip.h $(CERTZIP_LIBS)
	@mkdir -p $(O)
	$(CC) $(ALL_CFLAGS) $(CERTZIP_FLAGS) -c $< -o $@

# build.sh rebuilds only when the options, the compiler or the flags change.
$(WOLFSSL_LIB): $(WOLFSSL_SRC)/wolfssl/wolfcrypt/settings.h build/wolfssl/user_settings.h build/wolfssl/build.sh FORCE
	@CC="$(CC)" AR="$(AR)" CFLAGS="$(CFLAGS) $(PREFIXMAP) -ffunction-sections -fdata-sections" \
		sh build/wolfssl/build.sh $(WOLFSSL_SRC) $@

$(O)/scrypto.o: $(CRYPTO_SRC) src/lib/scrypto.h src/lib/blake3.h $(WOLFSSL_LIB)
	@mkdir -p $(O)
	$(CC) $(ALL_CFLAGS) $(WOLFSSL_FLAGS) -c $< -o $@

QUIC_FLAGS = -Isrc/proto/quic $(shell cat $(NGTCP2_LIB).cflags 2>/dev/null)

HY2_OBJS := $(O)/quic.o $(O)/qcssl.o $(O)/qcbrutal.o $(O)/hy2wire.o $(O)/hy2conn.o $(O)/hy2node.o $(O)/hy2run.o $(O)/hy2check.o $(O)/hy2dial.o $(O)/hy2loss.o

$(O)/quic.o: src/proto/quic/quic.c src/proto/quic/quic.h src/proto/quic/qcssl.h src/proto/quic/ngcc.h src/proto/quic/qcbrutal.h src/lib/osrand.h src/lib/tscratch.h src/lib/portpick.h $(NGTCP2_LIB)
	@mkdir -p $(O)
	$(CC) $(ALL_CFLAGS) $(QUIC_FLAGS) -c $< -o $@

$(O)/qcbrutal.o: src/proto/quic/qcbrutal.c src/proto/quic/qcbrutal.h
	@mkdir -p $(O)
	$(CC) $(ALL_CFLAGS) -c $< -o $@

$(O)/qcssl.o: src/proto/quic/qcssl.c src/proto/quic/qcssl.h src/proto/tls/certverify.h $(NGTCP2_LIB)
	@mkdir -p $(O)
	$(CC) $(ALL_CFLAGS) $(QUIC_FLAGS) -c $< -o $@

$(O)/hy2wire.o: src/proto/hysteria2/hy2wire.c src/proto/hysteria2/hy2wire.h src/proto/tls/hpack.h src/lib/scrypto.h
	@mkdir -p $(O)
	$(CC) $(ALL_CFLAGS) -Isrc/proto/hysteria2 -c $< -o $@

$(O)/hy2conn.o: src/proto/hysteria2/hy2conn.c src/proto/hysteria2/hy2conn.h src/proto/hysteria2/hy2wire.h src/proto/quic/quic.h src/proto/tls/reality.h src/lib/osrand.h
	@mkdir -p $(O)
	$(CC) $(ALL_CFLAGS) -Isrc/proto/quic -Isrc/proto/hysteria2 -c $< -o $@

HY2_CFLAGS = -Isrc/proto/quic -Isrc/proto/hysteria2

$(O)/hy2node.o: src/proto/hysteria2/hy2node.c $(HDR)
	@mkdir -p $(O)
	$(CC) $(ALL_CFLAGS) $(HY2_CFLAGS) -c $< -o $@

$(O)/hy2run.o: src/proto/hysteria2/hy2run.c $(HDR)
	@mkdir -p $(O)
	$(CC) $(ALL_CFLAGS) $(HY2_CFLAGS) -c $< -o $@

$(O)/hy2check.o: src/proto/hysteria2/hy2check.c $(HDR)
	@mkdir -p $(O)
	$(CC) $(ALL_CFLAGS) $(HY2_CFLAGS) -c $< -o $@

$(O)/hy2dial.o: src/proto/hysteria2/hy2dial.c $(HDR)
	@mkdir -p $(O)
	$(CC) $(ALL_CFLAGS) $(HY2_CFLAGS) -c $< -o $@

$(O)/hy2loss.o: src/proto/hysteria2/hy2loss.c src/proto/hysteria2/hy2loss.h
	@mkdir -p $(O)
	$(CC) $(ALL_CFLAGS) -c $< -o $@

$(D2_D1_GEN): $(D2_D1_GEN_SRC) ../backend-c/include/firc/strategy.h ../backend-c/include/firc/hash.h \
              ../backend-c/src/strategy/d1_fingerprint.h src/desync/dsygolden.h src/desync/dsyqgold.h \
              src/desync/dsyblob.h src/desync/dsyhello.h
	@mkdir -p $(O)/gen
	$(HOSTCC) $(D2_D1_GEN_CFLAGS) -o $@ $(D2_D1_GEN_SRC)

$(D2_D1_DESC_SRC): $(D2_D1_GEN)
	@mkdir -p $(O)/gen
	$(D2_D1_GEN) > $@.tmp
	mv $@.tmp $@

.PRECIOUS: $(D2_D1_GEN) $(D2_D1_DESC_SRC)

$(O)/tunvless: $(SRC) $(HDR) $(HY2_OBJS) $(O)/scrypto.o $(O)/certzip.o $(NGTCP2_LIB) $(WOLFSSL_LIB) $(CERTZIP_LIBS)
	@mkdir -p $(O)
	$(CC) $(ALL_CFLAGS) $(HY2_CFLAGS) $(DEFS) -o $@ $(SRC) $(HY2_OBJS) $(O)/scrypto.o $(O)/certzip.o $(NGTCP2_LIB) $(WOLFSSL_LIB) \
		$(CERTZIP_LIBS) $(LDFLAGS) -Wl,--gc-sections -lm -lpthread

install: $(O)/tunvless
	install -d $(DESTDIR)$(or $(PREFIX),/usr/local)/bin
	install -m 0755 $(O)/tunvless $(DESTDIR)$(or $(PREFIX),/usr/local)/bin/tunvless

# ---- tests ------------------------------------------------------------------------------
#
# Unit tests need neither the network nor wolfSSL: where a test needs TLS, it stubs it.
# Crypto tests link a wolfSSL built with the test-only options (certificate issuing and a TLS
# server for the peer side), in its own archive so the shipped one never carries them.

T        := $(O)/tests
T_CFLAGS  = -O1 -g $(WARN) -Wno-unused-function $(INC) -Itests $(if $(SANITIZE),-fsanitize=$(SANITIZE))
TW_LIB   := $(T)/wolfssl/libwolfssl.a
TW_FLAGS  = $(shell cat $(TW_LIB).cflags 2>/dev/null)

SCRATCH_SRC := src/lib/tscratch.c

DESYNC_SRC := src/desync/dsyhello.c src/desync/dsyblob.c src/desync/dsygolden.c src/desync/dsyplan.c src/desync/dsyframe.c src/desync/dsyflow.c

FMLINK_SRC := src/proto/transport/fmlink.c src/proto/transport/fmask.c src/proto/transport/fmfrag.c src/proto/transport/fmhc.c src/lib/osrand.c \
              src/proto/transport/fmsd.c src/proto/transport/fmsdtab.c src/lib/gorand.c

UNIT := h2match h2muxmatch hpackmatch xhupmatch wsmatch pqfallbackmatch b3match visionmatch submatch subpq vlinkmatch tungromatch tunnamematch tunnelmatch rtxmatch rawrelaymatch grpcmatch ctlmatch nodesmatch ctlnodesmatch ctlnodesseqmatch ctlmapmatch ctlinbmatch ibhsmatch dialmatch ratelogmatch xhoptsmatch xmuxmatch tun6match vreqmatch addr6match fmaskmatch fmlinkmatch tstackmatch tscratchmatch gorandmatch brutalmatch portpickmatch hy2lossmatch ttlinkmatch dsyhellomatch dsyblobmatch dsygoldenmatch dsyplanmatch dsyframematch regdommatch dsymemmatch dsycatmatch dsydsmmatch svcurlmatch d2_registrymatch d2poolmatch d2_flightmatch d2_enginematch d2_bootmatch d2_dialmatch d2capsmatch d2rawmatch d2_raw_enginematch dsypolicymemmatch dsypolicyrefmatch dsypolicyiomatch dsymemimportmatch dsypolicyiofaultmatch d2policy_adaptermatch dsyadapter_d1match dsypolicyctlmatch dsypolicyrtmatch dsypolicyd1match dsypolicylivematch dsypolicylearnmatch dsypolicyd2livematch d2probematch dsyprobe_d2match
CRYPTO_TESTS := scryptomatch hellofreeze echmatch vlessmatch takematch certzipmatch xudpmatch probematch ckmatch probetgtmatch xconnmatch fmsdmatch quicmatch hy2wirematch hy2connmatch hy2checkmatch hy2dialmatch qinitmatch dsyqplaymatch dsylearnmatch tlsiomatch

test: unit-test crypto-test $(O)/tunvless
	sh tests/tlssize.sh $(O)/tunvless
	@echo "all tests passed"

unit-test: $(addprefix $(T)/,$(UNIT))
	@set -e; for t in $(UNIT); do echo "== $$t"; $(T)/$$t; done

crypto-test: $(addprefix $(T)/,$(CRYPTO_TESTS))
	@set -e; for t in $(CRYPTO_TESTS); do echo "== $$t"; $(T)/$$t; done

$(T)/h2match: tests/h2match.c src/proto/tls/h2.c src/proto/tls/h2wire.c $(SCRATCH_SRC) $(HDR)
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -o $@ tests/h2match.c src/proto/tls/h2wire.c $(SCRATCH_SRC) -lpthread

$(T)/hpackmatch: tests/hpackmatch.c tests/hpackread.h src/proto/tls/hpack.c $(HDR)
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -o $@ tests/hpackmatch.c src/proto/tls/hpack.c

H2MUX_SRC := src/proto/tls/h2mux.c src/proto/tls/hpack.c src/proto/tls/h2wire.c src/proto/tls/h2.c $(SCRATCH_SRC)
$(T)/h2muxmatch: tests/h2muxmatch.c tests/hpackread.h $(H2MUX_SRC) $(HDR)
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -Wl,--wrap=calloc -o $@ tests/h2muxmatch.c $(H2MUX_SRC) -lpthread

XHUP_SRC := src/proto/tls/h2.c src/proto/tls/h2wire.c src/proto/transport/transport.c src/proto/transport/trsec.c \
            src/proto/transport/trdial.c src/proto/transport/sockmark.c src/proto/transport/trgrpc.c src/proto/tls/roots.c \
            src/proto/transport/trws.c src/proto/transport/trupgrade.c src/proto/transport/trpath.c \
            src/proto/transport/xhopts.c src/proto/transport/xhreq.c src/lib/osrand.c \
            src/proto/transport/xconn.c src/proto/tls/h2mux.c src/proto/tls/hpack.c src/proto/transport/trxmux.c src/proto/transport/xmux.c \
            src/proto/transport/fmlink.c src/proto/transport/fmfrag.c src/proto/transport/fmhc.c src/proto/transport/fmask.c \
            src/proto/transport/fmsd.c src/proto/transport/fmsdtab.c src/lib/gorand.c \
            src/lib/ckcode.c $(SCRATCH_SRC)
$(T)/xhupmatch: tests/xhupmatch.c tests/trvenc-stub.c src/proto/transport/trxhttp.c $(XHUP_SRC) $(T)/scrypto.o $(HDR)
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -Wl,--wrap=calloc -Wl,--wrap=xconn_io -o $@ tests/xhupmatch.c tests/trvenc-stub.c $(XHUP_SRC) $(T_FMCRYPTO) -lpthread

WS_SRC := src/proto/transport/trws.c src/proto/transport/trupgrade.c src/proto/transport/trpath.c \
          src/proto/transport/transport.c src/proto/transport/trsec.c src/proto/transport/trdial.c src/proto/transport/sockmark.c \
          src/proto/transport/trgrpc.c src/proto/transport/trxhttp.c src/proto/tls/h2.c \
          src/proto/tls/h2wire.c src/proto/transport/xhopts.c src/proto/transport/xhreq.c src/proto/tls/roots.c src/lib/osrand.c \
          src/proto/transport/xconn.c src/proto/tls/h2mux.c src/proto/tls/hpack.c src/proto/transport/trxmux.c src/proto/transport/xmux.c \
          src/proto/transport/fmlink.c src/proto/transport/fmfrag.c src/proto/transport/fmhc.c src/proto/transport/fmask.c \
          src/proto/transport/fmsd.c src/proto/transport/fmsdtab.c src/lib/gorand.c \
          src/lib/ckcode.c $(SCRATCH_SRC)
$(T)/wsmatch: tests/wsmatch.c tests/trvenc-stub.c $(WS_SRC) $(T)/scrypto.o $(HDR)
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -o $@ tests/wsmatch.c tests/trvenc-stub.c $(WS_SRC) $(T_FMCRYPTO) -lpthread

$(T)/xhoptsmatch: tests/xhoptsmatch.c src/proto/transport/xhopts.c src/proto/transport/xhreq.c src/lib/osrand.c $(HDR)
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -o $@ tests/xhoptsmatch.c src/proto/transport/xhopts.c src/proto/transport/xhreq.c src/lib/osrand.c

XMUX_SRC := $(XHUP_SRC) src/proto/transport/trxhttp.c
$(T)/xmuxmatch: tests/xmuxmatch.c tests/trvenc-stub.c $(XMUX_SRC) $(T)/scrypto.o $(HDR)
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -o $@ tests/xmuxmatch.c tests/trvenc-stub.c $(XMUX_SRC) $(T_FMCRYPTO) -lpthread

$(T)/pqfallbackmatch: tests/pqfallbackmatch.c src/proto/transport/trsec.c $(FMLINK_SRC) $(T)/scrypto.o $(HDR)
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -o $@ tests/pqfallbackmatch.c src/proto/transport/trsec.c $(FMLINK_SRC) $(T_FMCRYPTO) -lpthread

$(T)/b3match: tests/b3match.c src/lib/blake3.h
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -o $@ tests/b3match.c

$(T)/visionmatch: tests/visionmatch.c src/proto/vless/vision.c src/lib/osrand.c $(HDR)
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -Wl,--wrap=os_getrandom -o $@ tests/visionmatch.c src/proto/vless/vision.c src/lib/osrand.c -lpthread

SUB_SRC := src/proto/vless/sublink.c src/proto/vless/hy2link.c src/proto/vless/ttlink.c src/proto/vless/vlink.c src/proto/transport/trpath.c src/proto/transport/xhopts.c \
           src/proto/transport/fmask.c
$(T)/submatch: tests/submatch.c src/proto/vless/sub.c src/proto/vless/vless_proto.c $(SUB_SRC) $(HDR)
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -o $@ tests/submatch.c $(SUB_SRC)

$(T)/subpq: tests/subpq.c tests/sub-pq-samples.h src/proto/vless/sub.c src/proto/vless/vless_proto.c $(SUB_SRC) $(HDR)
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -o $@ tests/subpq.c src/proto/vless/sub.c src/proto/vless/vless_proto.c $(SUB_SRC)

$(T)/vlinkmatch: tests/vlinkmatch.c tests/sub-pq-samples.h src/proto/vless/sub.c src/proto/vless/vless_proto.c $(SUB_SRC) $(HDR)
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -o $@ tests/vlinkmatch.c src/proto/vless/sub.c src/proto/vless/vless_proto.c $(SUB_SRC)

$(T)/tungromatch: tests/tungromatch.c src/tunnel/tun.c $(HDR)
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -o $@ tests/tungromatch.c

$(T)/vreqmatch: tests/vreqmatch.c src/proto/vless/vless_proto.c $(HDR)
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -o $@ tests/vreqmatch.c src/proto/vless/vless_proto.c

$(T)/tun6match: tests/tun6match.c src/tunnel/tun.c $(HDR)
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -o $@ tests/tun6match.c src/tunnel/tun.c

$(T)/addr6match: tests/addr6match.c src/tunnel/ifcfg.c $(HDR)
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -o $@ tests/addr6match.c src/tunnel/ifcfg.c

$(T)/fmaskmatch: tests/fmaskmatch.c src/proto/transport/fmask.c $(HDR)
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -o $@ tests/fmaskmatch.c src/proto/transport/fmask.c

$(T)/fmlinkmatch: tests/fmlinkmatch.c tests/sdpeer.h $(FMLINK_SRC) $(T)/scrypto.o $(HDR)
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -o $@ tests/fmlinkmatch.c $(filter-out src/proto/transport/fmlink.c src/lib/osrand.c,$(FMLINK_SRC)) $(T_CRYPTO)

$(T)/tunnamematch: tests/tunnamematch.c src/tunnel/tun.c $(HDR)
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -o $@ tests/tunnamematch.c src/tunnel/tun.c

# grpcmatch includes trgrpc.c (its framing functions are static) and links the rest for real.
GRPC_TEST_SRC := $(filter-out src/proto/transport/trgrpc.c,$(XHUP_SRC)) src/proto/transport/trxhttp.c
$(T)/grpcmatch: tests/grpcmatch.c tests/trvenc-stub.c src/proto/transport/trgrpc.c $(GRPC_TEST_SRC) $(T)/scrypto.o $(HDR)
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -Wl,--wrap=calloc -o $@ tests/grpcmatch.c tests/trvenc-stub.c $(GRPC_TEST_SRC) $(T_FMCRYPTO) -lpthread

$(T)/ctlmatch: tests/ctlmatch.c src/control.c src/control.h src/lib/ckcode.c src/lib/ckcode.h
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -o $@ tests/ctlmatch.c src/control.c src/lib/ckcode.c -lpthread

$(T)/ctlmapmatch: tests/ctlmapmatch.c src/ctlmap.c src/ctlmap.h
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -o $@ tests/ctlmapmatch.c src/ctlmap.c -lpthread

$(T)/nodesmatch: tests/nodesmatch.c src/tunnel/nodes.c src/proto/transport/trdial.c src/proto/transport/sockmark.c $(HDR)
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -o $@ tests/nodesmatch.c src/tunnel/nodes.c src/proto/transport/sockmark.c -lpthread

$(T)/ratelogmatch: tests/ratelogmatch.c src/lib/ratelog.h
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -o $@ tests/ratelogmatch.c

$(T)/tstackmatch: tests/tstackmatch.c src/lib/tstack.h
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -o $@ tests/tstackmatch.c -lpthread

$(T)/gorandmatch: tests/gorandmatch.c src/lib/gorand.c src/lib/gorand.h tests/unit.h
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -o $@ tests/gorandmatch.c src/lib/gorand.c

$(T)/brutalmatch: tests/brutalmatch.c src/proto/quic/qcbrutal.c src/proto/quic/qcbrutal.h tests/unit.h
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -o $@ tests/brutalmatch.c src/proto/quic/qcbrutal.c

$(T)/portpickmatch: tests/portpickmatch.c src/lib/portpick.c src/lib/portpick.h tests/unit.h
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -o $@ tests/portpickmatch.c src/lib/portpick.c

$(T)/ttlinkmatch: tests/ttlinkmatch.c tests/ttlink-vectors.h src/proto/vless/sub.c src/proto/vless/vless_proto.c $(SUB_SRC) $(HDR)
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -o $@ tests/ttlinkmatch.c src/proto/vless/sub.c src/proto/vless/vless_proto.c $(SUB_SRC)

$(T)/dsyhellomatch: tests/dsyhellomatch.c tests/dsy-hello.h src/desync/dsyhello.h $(DESYNC_SRC) tests/unit.h
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -o $@ tests/dsyhellomatch.c $(DESYNC_SRC) src/lib/osrand.c

$(T)/dsyblobmatch: tests/dsyblobmatch.c tests/dsy-hello.h src/desync/dsyhello.h src/desync/dsyblob.h $(DESYNC_SRC) tests/unit.h
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -o $@ tests/dsyblobmatch.c $(DESYNC_SRC) src/lib/osrand.c

$(T)/dsygoldenmatch: tests/dsygoldenmatch.c src/desync/dsygolden.h $(DESYNC_SRC) tests/unit.h
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -o $@ tests/dsygoldenmatch.c $(DESYNC_SRC) src/lib/osrand.c

$(T)/dsyplanmatch: tests/dsyplanmatch.c tests/dsy-hello.h src/desync/dsyhello.h src/desync/dsyblob.h src/desync/dsygolden.h src/desync/dsyplan.h $(DESYNC_SRC) src/lib/osrand.c tests/unit.h
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -o $@ tests/dsyplanmatch.c $(DESYNC_SRC) src/lib/osrand.c

$(T)/regdommatch: tests/regdommatch.c $(REGDOMAIN_SRC) ../backend-c/include/firc/regdomain.h tests/unit.h
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -o $@ tests/regdommatch.c $(REGDOMAIN_SRC)

$(T)/dsymemmatch: tests/dsymemmatch.c src/desync/dsymem.c src/desync/dsymem.h src/desync/dsyqgold.h tests/dsymem-stage3.h $(REGDOMAIN_SRC) ../backend-c/include/firc/regdomain.h tests/unit.h
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -o $@ tests/dsymemmatch.c src/desync/dsymem.c $(REGDOMAIN_SRC) -lm -lpthread

$(T)/dsycatmatch: tests/dsycatmatch.c src/desync/dsycat.c src/desync/dsycat.h src/desync/dsymem.c src/desync/dsymem.h src/desync/dsygolden.c src/desync/dsyqgold.c src/desync/dsyqgold.h $(REGDOMAIN_SRC) ../backend-c/include/firc/regdomain.h tests/unit.h
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -o $@ tests/dsycatmatch.c src/desync/dsycat.c src/desync/dsymem.c src/desync/dsygolden.c src/desync/dsyqgold.c $(REGDOMAIN_SRC) -lm -lpthread

$(T)/dsypolicymemmatch: tests/dsypolicymemmatch.c src/desync/dsypolicy.c src/desync/dsypolicy.h $(DESYNC2_BOOT_SRC) $(PR1_JSONFREE_SRC) $(D2_D1_DESC_SRC) $(REGDOMAIN_SRC) ../backend-c/include/firc/regdomain.h $(HDR) tests/unit.h
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -DD2_TEST_FIXTURE_DIR='"$(CURDIR)/tests/fixtures"' -o $@ tests/dsypolicymemmatch.c src/desync/dsypolicy.c $(DESYNC2_BOOT_SRC) $(PR1_JSONFREE_SRC) $(D2_D1_DESC_SRC) $(REGDOMAIN_SRC) -lm -lpthread

$(T)/dsypolicyrefmatch: tests/dsypolicyrefmatch.c src/desync/dsypolicy.c src/desync/dsypolicy.h $(REGDOMAIN_SRC) ../backend-c/include/firc/regdomain.h tests/unit.h
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -o $@ tests/dsypolicyrefmatch.c src/desync/dsypolicy.c $(REGDOMAIN_SRC) -lm -lpthread

$(T)/dsymemimportmatch: tests/dsymemimportmatch.c src/desync/dsymem.c src/desync/dsymem.h src/desync/dsyqgold.h $(REGDOMAIN_SRC) ../backend-c/include/firc/regdomain.h tests/unit.h
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -o $@ tests/dsymemimportmatch.c src/desync/dsymem.c $(REGDOMAIN_SRC) -lm -lpthread

$(T)/dsypolicyiomatch: tests/dsypolicyiomatch.c src/desync/dsypolicy_io.c src/desync/dsypolicy_io.h $(DESYNC2_BOOT_SRC) $(PR1_JSONFREE_SRC) $(D2_D1_DESC_SRC) $(HDR) tests/unit.h
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -DD2_TEST_FIXTURE_DIR='"$(CURDIR)/tests/fixtures"' -o $@ tests/dsypolicyiomatch.c src/desync/dsypolicy_io.c $(DESYNC2_BOOT_SRC) $(PR1_JSONFREE_SRC) $(D2_D1_DESC_SRC) -lm -lpthread

$(T)/dsypolicyiofaultmatch: tests/dsypolicyiofaultmatch.c src/desync/dsypolicy_io.c src/desync/dsypolicy_io.h tests/unit.h
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -o $@ tests/dsypolicyiofaultmatch.c src/desync/dsypolicy_io.c -lm -lpthread

$(T)/d2policy_adaptermatch: tests/d2policy_adaptermatch.c src/desync2/d2policy_adapter.c src/desync2/d2policy_adapter.h src/desync/dsypolicy.h $(DESYNC2_BOOT_SRC) $(DESYNC2_CAPS_SRC) $(DESYNC2_RAW_SRC) $(DESYNC2_POOL_SRC) $(DESYNC2_FLIGHT_SRC) $(PR1_JSONFREE_SRC) $(D2_D1_DESC_SRC) $(HDR) tests/unit.h
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -DD2_TEST_FIXTURE_DIR='"$(CURDIR)/tests/fixtures"' -o $@ tests/d2policy_adaptermatch.c src/desync2/d2policy_adapter.c $(DESYNC2_BOOT_SRC) $(DESYNC2_CAPS_SRC) $(DESYNC2_RAW_SRC) $(DESYNC2_POOL_SRC) $(DESYNC2_FLIGHT_SRC) $(PR1_JSONFREE_SRC) $(D2_D1_DESC_SRC) -lm -lpthread

$(T)/dsyadapter_d1match: tests/dsyadapter_d1match.c src/desync/dsyadapter_d1.c src/desync/dsyadapter_d1.h src/desync/dsypolicy.h src/desync/dsyflow.h tests/unit.h
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -o $@ tests/dsyadapter_d1match.c src/desync/dsyadapter_d1.c

$(T)/dsypolicyctlmatch: tests/dsypolicyctlmatch.c src/control.c src/control.h src/lib/ckcode.c src/lib/ckcode.h tests/unit.h
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -o $@ tests/dsypolicyctlmatch.c src/control.c src/lib/ckcode.c -lpthread

$(T)/ctlnodesseqmatch: tests/ctlnodesseqmatch.c src/proto/transport/trdial.c $(CTLN_SRC) $(HDR) tests/unit.h
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -o $@ tests/ctlnodesseqmatch.c src/proto/transport/trdial.c $(CTLN_SRC) src/proto/svcurl.c -lpthread

$(T)/dsypolicyrtmatch: tests/dsypolicyrtmatch.c src/desync/dsypolicy_rt.c src/desync/dsypolicy_rt.h src/desync/dsypolicy.c src/desync/dsypolicy_io.c src/desync/dsymem.c src/desync2/d2policy_adapter.c src/desync2/d2policy_adapter.h src/desync2/d2probe.c src/desync2/d2probe.h $(DESYNC2_BOOT_SRC) $(DESYNC2_CAPS_SRC) $(DESYNC2_RAW_SRC) $(DESYNC2_POOL_SRC) $(DESYNC2_FLIGHT_SRC) $(DESYNC2_ENGINE_SRC) $(PR1_JSONFREE_SRC) $(D2_D1_DESC_SRC) $(REGDOMAIN_SRC) ../backend-c/include/firc/regdomain.h src/control.c src/lib/ckcode.c $(HDR) tests/unit.h
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -DD2_TEST_FIXTURE_DIR='"$(CURDIR)/tests/fixtures"' -o $@ tests/dsypolicyrtmatch.c src/desync/dsypolicy_rt.c src/desync/dsypolicy.c src/desync/dsypolicy_io.c src/desync/dsymem.c src/desync2/d2policy_adapter.c src/desync2/d2probe.c src/lib/osrand.c $(DESYNC2_BOOT_SRC) $(DESYNC2_CAPS_SRC) $(DESYNC2_RAW_SRC) $(DESYNC2_POOL_SRC) $(DESYNC2_FLIGHT_SRC) $(DESYNC2_ENGINE_SRC) $(PR1_JSONFREE_SRC) $(D2_D1_DESC_SRC) $(REGDOMAIN_SRC) src/control.c src/lib/ckcode.c -lm -lpthread

$(T)/dsypolicyd1match: tests/dsypolicyd1match.c src/desync/dsypolicy.c src/desync/dsypolicy.h src/desync/dsymem.c src/desync/dsymem.h src/desync/dsycat.c src/desync/dsycat.h src/desync/dsygolden.c src/desync/dsyqgold.c src/desync/dsyadapter_d1.c $(REGDOMAIN_SRC) ../backend-c/include/firc/regdomain.h $(HDR) tests/unit.h
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -o $@ tests/dsypolicyd1match.c src/desync/dsypolicy.c src/desync/dsymem.c src/desync/dsycat.c src/desync/dsygolden.c src/desync/dsyqgold.c src/desync/dsyadapter_d1.c $(REGDOMAIN_SRC) -lm -lpthread

$(T)/dsyflow_gnu.o: src/desync/dsyflow.c src/desync/dsyflow.h src/desync/dsygolden.h $(HDR)
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -D_GNU_SOURCE -c src/desync/dsyflow.c -o $@

$(T)/dsypolicylivematch: tests/dsypolicylivematch.c tests/dsy-hello.h src/desync/dsydial.c src/desync/dsydial.h src/desync/dsypolicy_rt.c src/desync/dsypolicy.c src/desync/dsypolicy_io.c src/desync/dsymem.c src/desync/dsycat.c src/desync/dsydsm.c src/desync/dsyadapter_d1.c $(DESYNC_SRC) $(T)/dsyflow_gnu.o src/desync/dsyquic.c src/desync/dsyqhdr.c src/desync/dsyqgold.c src/desync/dsyqplay.c src/lib/osrand.c src/desync2/d2policy_adapter.c src/desync2/d2probe.c $(DESYNC2_BOOT_SRC) $(DESYNC2_CAPS_SRC) $(DESYNC2_RAW_SRC) $(DESYNC2_POOL_SRC) $(DESYNC2_FLIGHT_SRC) $(DESYNC2_ENGINE_SRC) $(PR1_JSONFREE_SRC) $(D2_D1_DESC_SRC) $(REGDOMAIN_SRC) ../backend-c/include/firc/regdomain.h src/control.c src/lib/ckcode.c $(HDR) tests/unit.h
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -DD2_TEST_FIXTURE_DIR='"$(CURDIR)/tests/fixtures"' -o $@ tests/dsypolicylivematch.c src/desync/dsydial.c src/desync/dsypolicy_rt.c src/desync/dsypolicy.c src/desync/dsypolicy_io.c src/desync/dsymem.c src/desync/dsycat.c src/desync/dsydsm.c src/desync/dsyadapter_d1.c $(filter-out src/desync/dsyflow.c,$(DESYNC_SRC)) $(T)/dsyflow_gnu.o src/desync/dsyquic.c src/desync/dsyqhdr.c src/desync/dsyqgold.c src/desync/dsyqplay.c src/lib/osrand.c src/desync2/d2policy_adapter.c src/desync2/d2probe.c $(DESYNC2_BOOT_SRC) $(DESYNC2_CAPS_SRC) $(DESYNC2_RAW_SRC) $(DESYNC2_POOL_SRC) $(DESYNC2_FLIGHT_SRC) $(DESYNC2_ENGINE_SRC) $(PR1_JSONFREE_SRC) $(D2_D1_DESC_SRC) $(REGDOMAIN_SRC) src/control.c src/lib/ckcode.c -lm -lpthread
$(T)/dsypolicyd2livematch: tests/dsypolicyd2livematch.c tests/dsy-hello.h src/desync/dsydial.c src/desync/dsydial.h src/desync/dsypolicy_rt.c src/desync/dsypolicy.c src/desync/dsypolicy_io.c src/desync/dsymem.c src/desync/dsycat.c src/desync/dsydsm.c src/desync/dsyadapter_d1.c $(DESYNC_SRC) $(T)/dsyflow_gnu.o src/desync/dsyquic.c src/desync/dsyqhdr.c src/desync/dsyqgold.c src/desync/dsyqplay.c src/lib/osrand.c src/desync2/d2policy_adapter.c src/desync2/d2probe.c $(DESYNC2_BOOT_SRC) $(DESYNC2_CAPS_SRC) $(DESYNC2_RAW_SRC) $(DESYNC2_POOL_SRC) $(DESYNC2_FLIGHT_SRC) $(DESYNC2_ENGINE_SRC) $(PR1_JSONFREE_SRC) $(D2_D1_DESC_SRC) $(REGDOMAIN_SRC) ../backend-c/include/firc/regdomain.h src/control.c src/lib/ckcode.c $(HDR) tests/unit.h
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -DD2_TEST_FIXTURE_DIR='"$(CURDIR)/tests/fixtures"' -DD2_TLSREC_FIXTURE='"$(CURDIR)/tests/desync2/fixtures/d2_tlsrec.snap"' -o $@ tests/dsypolicyd2livematch.c src/desync/dsydial.c src/desync/dsypolicy_rt.c src/desync/dsypolicy.c src/desync/dsypolicy_io.c src/desync/dsymem.c src/desync/dsycat.c src/desync/dsydsm.c src/desync/dsyadapter_d1.c $(filter-out src/desync/dsyflow.c,$(DESYNC_SRC)) $(T)/dsyflow_gnu.o src/desync/dsyquic.c src/desync/dsyqhdr.c src/desync/dsyqgold.c src/desync/dsyqplay.c src/lib/osrand.c src/desync2/d2policy_adapter.c src/desync2/d2probe.c $(DESYNC2_BOOT_SRC) $(DESYNC2_CAPS_SRC) $(DESYNC2_RAW_SRC) $(DESYNC2_POOL_SRC) $(DESYNC2_FLIGHT_SRC) $(DESYNC2_ENGINE_SRC) $(PR1_JSONFREE_SRC) $(D2_D1_DESC_SRC) $(REGDOMAIN_SRC) src/control.c src/lib/ckcode.c -lm -lpthread

$(T)/dsyprobe_d2match: tests/dsyprobe_d2match.c tests/dsy-hello.h src/desync/dsydial.c src/desync/dsydial.h src/desync/dsypolicy_rt.c src/desync/dsypolicy.c src/desync/dsypolicy_io.c src/desync/dsymem.c src/desync/dsycat.c src/desync/dsydsm.c src/desync/dsyadapter_d1.c src/desync/dsylearn.c src/desync/dsylearn.h $(DESYNC_SRC) $(T)/dsyflow_gnu.o src/desync/dsyquic.c src/desync/dsyqhdr.c src/desync/dsyqgold.c src/desync/dsyqplay.c src/lib/osrand.c src/desync2/d2policy_adapter.c src/desync2/d2probe.c src/desync2/d2probe.h $(DESYNC2_BOOT_SRC) $(DESYNC2_CAPS_SRC) $(DESYNC2_RAW_SRC) $(DESYNC2_POOL_SRC) $(DESYNC2_FLIGHT_SRC) $(DESYNC2_ENGINE_SRC) $(PR1_JSONFREE_SRC) $(D2_D1_DESC_SRC) $(REGDOMAIN_SRC) ../backend-c/include/firc/regdomain.h src/control.c src/lib/ckcode.c $(HDR) tests/unit.h
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -DD2_TEST_FIXTURE_DIR='"$(CURDIR)/tests/fixtures"' -o $@ tests/dsyprobe_d2match.c src/desync/dsydial.c src/desync/dsypolicy_rt.c src/desync/dsypolicy.c src/desync/dsypolicy_io.c src/desync/dsymem.c src/desync/dsycat.c src/desync/dsydsm.c src/desync/dsyadapter_d1.c src/desync/dsylearn.c $(filter-out src/desync/dsyflow.c,$(DESYNC_SRC)) $(T)/dsyflow_gnu.o src/desync/dsyquic.c src/desync/dsyqhdr.c src/desync/dsyqgold.c src/desync/dsyqplay.c src/lib/osrand.c src/desync2/d2policy_adapter.c src/desync2/d2probe.c $(DESYNC2_BOOT_SRC) $(DESYNC2_CAPS_SRC) $(DESYNC2_RAW_SRC) $(DESYNC2_POOL_SRC) $(DESYNC2_FLIGHT_SRC) $(DESYNC2_ENGINE_SRC) $(PR1_JSONFREE_SRC) $(D2_D1_DESC_SRC) $(REGDOMAIN_SRC) src/control.c src/lib/ckcode.c -lm -lpthread

$(T)/dsypolicylearnmatch: tests/dsypolicylearnmatch.c src/desync/dsylearn.c src/desync/dsylearn.h src/desync/dsypolicy_rt.c src/desync/dsypolicy.c src/desync/dsypolicy_io.c src/desync/dsymem.c src/desync/dsycat.c src/desync/dsyadapter_d1.c src/desync2/d2policy_adapter.c src/desync2/d2probe.c $(DESYNC2_BOOT_SRC) $(DESYNC2_CAPS_SRC) $(DESYNC2_RAW_SRC) $(DESYNC2_POOL_SRC) $(DESYNC2_FLIGHT_SRC) $(DESYNC2_ENGINE_SRC) $(PR1_JSONFREE_SRC) $(D2_D1_DESC_SRC) $(REGDOMAIN_SRC) ../backend-c/include/firc/regdomain.h src/control.c src/lib/ckcode.c $(HDR) tests/unit.h
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -DD2_TEST_FIXTURE_DIR='"$(CURDIR)/tests/fixtures"' -o $@ tests/dsypolicylearnmatch.c src/desync/dsylearn.c src/desync/dsypolicy_rt.c src/desync/dsypolicy.c src/desync/dsypolicy_io.c src/desync/dsymem.c src/desync/dsycat.c src/desync/dsyadapter_d1.c src/desync2/d2policy_adapter.c src/desync2/d2probe.c src/lib/osrand.c $(DESYNC2_BOOT_SRC) $(DESYNC2_CAPS_SRC) $(DESYNC2_RAW_SRC) $(DESYNC2_POOL_SRC) $(DESYNC2_FLIGHT_SRC) $(DESYNC2_ENGINE_SRC) $(PR1_JSONFREE_SRC) $(D2_D1_DESC_SRC) $(REGDOMAIN_SRC) src/control.c src/lib/ckcode.c -lm -lpthread

$(T)/d2_registrymatch: tests/d2_registrymatch.c $(DESYNC2_BOOT_SRC) $(PR1_JSONFREE_SRC) $(D2_D1_DESC_SRC) $(HDR) tests/unit.h
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -DD2_TEST_FIXTURE_DIR='"$(CURDIR)/tests/fixtures"' -o $@ tests/d2_registrymatch.c $(DESYNC2_BOOT_SRC) $(PR1_JSONFREE_SRC) $(D2_D1_DESC_SRC)

$(T)/d2poolmatch: tests/d2poolmatch.c $(DESYNC2_POOL_SRC) $(HDR) tests/unit.h
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -o $@ tests/d2poolmatch.c $(DESYNC2_POOL_SRC)

$(T)/d2_flightmatch: tests/d2_flightmatch.c tests/d2_testir.h $(DESYNC2_FLIGHT_SRC) $(DESYNC2_BOOT_SRC) $(PR1_JSONFREE_SRC) $(D2_D1_DESC_SRC) $(HDR) tests/unit.h
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -DD2_TEST_FIXTURE_DIR='"$(CURDIR)/tests/fixtures"' -o $@ tests/d2_flightmatch.c $(DESYNC2_FLIGHT_SRC) $(DESYNC2_BOOT_SRC) $(PR1_JSONFREE_SRC) $(D2_D1_DESC_SRC)

$(T)/d2_enginematch: tests/d2_enginematch.c tests/d2_testir.h $(DESYNC2_BOOT_SRC) $(DESYNC2_CORE_SRC) $(PR1_JSONFREE_SRC) $(D2_D1_DESC_SRC) src/lib/osrand.c $(HDR) tests/unit.h
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -DD2_TEST_FIXTURE_DIR='"$(CURDIR)/tests/fixtures"' -o $@ tests/d2_enginematch.c $(DESYNC2_BOOT_SRC) $(DESYNC2_CORE_SRC) $(PR1_JSONFREE_SRC) $(D2_D1_DESC_SRC) src/lib/osrand.c -lpthread

$(T)/d2_bootmatch: tests/d2_bootmatch.c tests/d2_testir.h $(DESYNC2_D2BOOT_SRC) $(DESYNC2_BOOT_SRC) $(DESYNC2_CORE_SRC) $(PR1_JSONFREE_SRC) $(D2_D1_DESC_SRC) src/control.c src/lib/ckcode.c src/lib/osrand.c $(HDR) tests/unit.h
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -DD2_TEST_FIXTURE_DIR='"$(CURDIR)/tests/fixtures"' -o $@ tests/d2_bootmatch.c $(DESYNC2_D2BOOT_SRC) $(DESYNC2_BOOT_SRC) $(DESYNC2_CORE_SRC) $(PR1_JSONFREE_SRC) $(D2_D1_DESC_SRC) src/control.c src/lib/ckcode.c src/lib/osrand.c -lpthread

$(T)/d2_dialmatch: tests/d2_dialmatch.c tests/d2_testir.h $(DESYNC2_DIAL_SRC) $(DESYNC2_BOOT_SRC) $(DESYNC2_CORE_SRC) $(PR1_JSONFREE_SRC) $(D2_D1_DESC_SRC) src/lib/osrand.c $(HDR) tests/unit.h
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -DD2_TEST_FIXTURE_DIR='"$(CURDIR)/tests/fixtures"' -o $@ tests/d2_dialmatch.c $(DESYNC2_DIAL_SRC) $(DESYNC2_BOOT_SRC) $(DESYNC2_CORE_SRC) $(PR1_JSONFREE_SRC) $(D2_D1_DESC_SRC) src/lib/osrand.c -lpthread

$(T)/d2_raw_enginematch: tests/d2_raw_enginematch.c tests/d2_testir.h $(DESYNC2_BOOT_SRC) $(DESYNC2_CORE_SRC) $(PR1_JSONFREE_SRC) $(D2_D1_DESC_SRC) src/lib/osrand.c $(HDR) tests/unit.h
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -DD2_TEST_FIXTURE_DIR='"$(CURDIR)/tests/fixtures"' -o $@ tests/d2_raw_enginematch.c $(DESYNC2_BOOT_SRC) $(DESYNC2_CORE_SRC) $(PR1_JSONFREE_SRC) $(D2_D1_DESC_SRC) src/lib/osrand.c -lpthread

$(T)/d2probematch: tests/d2probematch.c tests/dsy-hello.h src/desync2/d2probe.c src/desync2/d2probe.h $(DESYNC2_BOOT_SRC) $(DESYNC2_CORE_SRC) $(PR1_JSONFREE_SRC) $(D2_D1_DESC_SRC) src/lib/osrand.c $(HDR) tests/unit.h
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -DD2_TEST_FIXTURE_DIR='"$(CURDIR)/tests/fixtures"' -DD2_TLSREC_FIXTURE='"$(CURDIR)/tests/desync2/fixtures/d2_tlsrec.snap"' -o $@ tests/d2probematch.c src/desync2/d2probe.c $(DESYNC2_BOOT_SRC) $(DESYNC2_CORE_SRC) $(PR1_JSONFREE_SRC) $(D2_D1_DESC_SRC) src/lib/osrand.c -lpthread

$(T)/d2capsmatch: tests/d2capsmatch.c $(DESYNC2_CAPS_SRC) $(HDR) tests/unit.h
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -o $@ tests/d2capsmatch.c $(DESYNC2_CAPS_SRC)

$(T)/d2rawmatch: tests/d2rawmatch.c $(DESYNC2_BOOT_SRC) $(DESYNC2_POOL_SRC) $(DESYNC2_FLIGHT_SRC) $(DESYNC2_RAW_SRC) $(PR1_JSONFREE_SRC) $(D2_D1_DESC_SRC) $(HDR) tests/unit.h
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -DD2_TEST_FIXTURE_DIR='"$(CURDIR)/tests/fixtures"' -o $@ tests/d2rawmatch.c $(DESYNC2_BOOT_SRC) $(DESYNC2_POOL_SRC) $(DESYNC2_FLIGHT_SRC) $(DESYNC2_RAW_SRC) $(PR1_JSONFREE_SRC) $(D2_D1_DESC_SRC)

$(T)/dsydsmmatch: tests/dsydsmmatch.c src/desync/dsydsm.c src/desync/dsydsm.h tests/unit.h
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -o $@ tests/dsydsmmatch.c src/desync/dsydsm.c

$(T)/dsyframematch: tests/dsyframematch.c src/desync/dsyframe.h src/desync/dsyplan.h $(DESYNC_SRC) tests/unit.h
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -o $@ tests/dsyframematch.c $(DESYNC_SRC) src/lib/osrand.c

$(T)/dsyplay: tests/dsyplay.c tests/dsy-hello.h src/desync/dsyflow.h $(DESYNC_SRC) src/lib/osrand.c
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -o $@ tests/dsyplay.c $(DESYNC_SRC) src/lib/osrand.c

$(T)/dsyprobe: tests/dsyprobe.c tests/dsy-hello.h src/desync/dsyflow.h src/desync/dsyblob.h $(DESYNC_SRC) src/lib/osrand.c
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -o $@ tests/dsyprobe.c $(DESYNC_SRC) src/lib/osrand.c

$(T)/dsymempre: tests/dsymempre.c src/desync/dsymem.c src/desync/dsymem.h src/desync/dsyqgold.h $(REGDOMAIN_SRC) ../backend-c/include/firc/regdomain.h
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -o $@ tests/dsymempre.c src/desync/dsymem.c $(REGDOMAIN_SRC) -lm -lpthread

$(T)/hy2lossmatch: tests/hy2lossmatch.c src/proto/hysteria2/hy2loss.c src/proto/hysteria2/hy2loss.h tests/unit.h
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -o $@ tests/hy2lossmatch.c src/proto/hysteria2/hy2loss.c

$(T)/tscratchmatch: tests/tscratchmatch.c src/lib/tscratch.c src/lib/tscratch.h tests/unit.h
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -Wl,--wrap=calloc -Wl,--wrap=free -Wl,--wrap=pthread_key_create -Wl,--wrap=pthread_setspecific -o $@ tests/tscratchmatch.c src/lib/tscratch.c -lpthread

$(T)/dialmatch: tests/dialmatch.c src/proto/transport/trdial.c src/proto/transport/sockmark.c $(HDR)
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -Wl,--wrap=setsockopt -Wl,--wrap=__setsockopt64 -o $@ tests/dialmatch.c -lpthread

CTLN_SRC := src/ctlnodes.c src/ctlmap.c src/ctlinb.c src/control.c src/lib/ckcode.c src/tunnel/nodes.c src/proto/vless/sub.c \
            src/proto/vless/vless_proto.c src/proto/transport/sockmark.c $(SUB_SRC)
$(T)/ctlnodesmatch: tests/ctlnodesmatch.c tests/sub-pq-samples.h src/proto/transport/trdial.c $(CTLN_SRC) $(HDR)
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -o $@ tests/ctlnodesmatch.c $(CTLN_SRC) src/proto/svcurl.c -lpthread

$(T)/ctlinbmatch: tests/ctlinbmatch.c src/proto/transport/trdial.c $(CTLN_SRC) $(HDR)
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -o $@ tests/ctlinbmatch.c $(CTLN_SRC) -lpthread

$(T)/ibhsmatch: tests/ibhsmatch.c src/tunnel/ibhs.c src/tunnel/ibhs.h src/ctlinb.h
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -o $@ tests/ibhsmatch.c src/tunnel/ibhs.c

$(T)/rtxmatch: tests/rtxmatch.c src/tunnel/rtx.c src/tunnel/rtx.h
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -o $@ tests/rtxmatch.c src/tunnel/rtx.c

$(T)/rawrelaymatch: tests/rawrelaymatch.c src/tunnel/rawrelay.c src/tunnel/rawrelay.h tests/unit.h
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -Wl,--wrap=splice -Wl,--wrap=send -o $@ tests/rawrelaymatch.c src/tunnel/rawrelay.c

TUNNEL_TEST_SRC := src/tunnel/rawrelay.c src/control.c src/lib/ckcode.c src/ctlmap.c src/tunnel/tun.c src/tunnel/rtx.c src/tunnel/ifcfg.c src/proto/vless/vless_proto.c \
                   src/proto/vless/vision.c src/proto/vless/vldial.c src/lib/osrand.c src/tunnel/ibhs.c src/tunnel/nodes.c \
                   src/ctlinb.c src/ctlnodes.c src/proto/vless/sub.c src/proto/transport/trdial.c src/proto/transport/sockmark.c \
                   $(SUB_SRC)
$(T)/tunnelmatch: tests/tunnelmatch.c src/tunnel/stack.c src/tunnel/pool.c $(TUNNEL_TEST_SRC) src/desync/dsyqhdr.c src/proto/svcurl.c $(HDR)
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -Wl,--wrap=epoll_ctl -o $@ tests/tunnelmatch.c $(TUNNEL_TEST_SRC) src/desync/dsyqhdr.c src/proto/svcurl.c -lpthread -ldl

# -- crypto tests: the test wolfSSL and the crypto layer built against it --

$(TW_LIB): $(WOLFSSL_SRC)/wolfssl/wolfcrypt/settings.h build/wolfssl/user_settings.h build/wolfssl/build.sh FORCE
	@CC="$(CC)" AR="$(AR)" CFLAGS="-O2 -g" \
		STEER_WOLFSSL_DEFS="-DWOLFSSL_CERT_GEN -DWOLFSSL_CERT_EXT -DSTEER_WOLFSSL_SERVER" \
		sh build/wolfssl/build.sh $(WOLFSSL_SRC) $@

$(T)/scrypto.o: $(CRYPTO_SRC) src/lib/scrypto.h src/lib/blake3.h $(TW_LIB)
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) $(TW_FLAGS) -c $< -o $@

$(T)/certgen.o: tests/certgen.c tests/certgen.h $(TW_LIB)
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) $(TW_FLAGS) -c $< -o $@

T_CRYPTO = $(T)/scrypto.o src/lib/osrand.c $(TW_LIB) -lpthread

TN_LIB   := $(T)/ngtcp2/libngtcp2.a
TN_FLAGS  = $(shell cat $(TN_LIB).cflags 2>/dev/null)
QC_TFLAGS = -Isrc/proto/quic -DQC_WITH_SERVER

$(TN_LIB): $(NGTCP2_SRC)/.steer-ngtcp2 build/ngtcp2/build.sh build/archive.sh $(TW_LIB) FORCE
	@CC="$(CC)" AR="$(AR)" CFLAGS="-O2 -g" FIRC_CFLAGS="$(WARN) -DQC_WITH_SERVER$(if $(SANITIZE), -fsanitize=$(SANITIZE))" \
		sh build/ngtcp2/build.sh $(NGTCP2_SRC) $@ $(TW_LIB)

$(T)/quic.o: src/proto/quic/quic.c src/proto/quic/quic.h src/proto/quic/qcssl.h src/proto/quic/ngcc.h src/proto/quic/qcbrutal.h src/lib/osrand.h src/lib/tscratch.h src/lib/portpick.h $(TN_LIB)
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) $(QC_TFLAGS) $(TN_FLAGS) -c $< -o $@

$(T)/qcbrutal.o: src/proto/quic/qcbrutal.c src/proto/quic/qcbrutal.h
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -c $< -o $@

$(T)/qcssl.o: src/proto/quic/qcssl.c src/proto/quic/qcssl.h src/proto/tls/certverify.h $(TN_LIB)
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) $(QC_TFLAGS) $(TN_FLAGS) -c $< -o $@

$(T)/quicmatch: tests/quicmatch.c tests/hoppair.h tests/certgen.h tests/unit.h $(T)/quic.o $(T)/qcssl.o $(T)/qcbrutal.o $(T)/certgen.o $(T)/scrypto.o $(HDR)
	$(CC) $(T_CFLAGS) $(QC_TFLAGS) -Wl,--wrap=connect -Wl,--wrap=getsockopt -Wl,--wrap=sendmsg -Wl,--wrap=sendmmsg -Wl,--wrap=recvmmsg \
		-Wl,--wrap=__getsockopt64 -Wl,--wrap=__sendmsg64 -Wl,--wrap=__sendmmsg64 -Wl,--wrap=__recvmmsg64 -o $@ tests/quicmatch.c $(T)/quic.o $(T)/qcssl.o $(T)/qcbrutal.o $(T)/certgen.o src/lib/portpick.c $(SCRATCH_SRC) $(TN_LIB) $(T_CRYPTO)

T_FMCRYPTO = -Wl,--wrap=sc_wipe $(T)/scrypto.o $(TW_LIB)

$(T)/certzip.o: src/lib/certzip.c src/lib/certzip.h $(CERTZIP_LIBS)
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) $(CERTZIP_FLAGS) -c $< -o $@

T_CERTZIP = $(T)/certzip.o $(CERTZIP_LIBS)

$(T)/certzipmatch: tests/certzipmatch.c tests/certzip-samples.h $(T)/certzip.o
	$(CC) $(T_CFLAGS) -Wl,--wrap=malloc -o $@ tests/certzipmatch.c $(T_CERTZIP)
CLIENT_SRC := src/proto/svcurl.c src/proto/svcget.c src/proto/vless/client.c src/proto/vless/vless_proto.c src/proto/vless/vision.c \
              src/proto/vless/sub.c src/proto/vless/sublink.c src/proto/vless/hy2link.c src/proto/vless/ttlink.c src/proto/vless/vlink.c src/proto/transport/fmask.c \
              src/proto/transport/transport.c src/proto/transport/trsec.c src/proto/transport/trgrpc.c \
              src/proto/transport/trxhttp.c src/proto/transport/trupgrade.c src/proto/transport/trws.c \
              src/proto/transport/trpath.c src/proto/transport/trvenc.c \
              src/proto/transport/xhopts.c src/proto/transport/xhreq.c src/proto/transport/xconn.c \
              src/proto/transport/trxmux.c src/proto/transport/xmux.c \
              src/proto/transport/fmlink.c src/proto/transport/fmfrag.c src/proto/transport/fmhc.c \
              src/proto/transport/fmsd.c src/proto/transport/fmsdtab.c src/lib/gorand.c \
              src/proto/tls/tls13.c src/proto/tls/certverify.c src/proto/tls/reality.c src/proto/tls/h2.c \
              src/proto/tls/h2wire.c src/proto/tls/h2mux.c src/proto/tls/hpack.c src/proto/tls/ech.c \
              src/lib/ckcode.c $(SCRATCH_SRC)

FMSD_SRC := src/proto/transport/fmsd.c src/proto/transport/fmsdtab.c src/proto/transport/fmask.c src/lib/gorand.c
$(T)/fmsdmatch: tests/fmsdmatch.c tests/sdpeer.h $(FMSD_SRC) src/proto/transport/fmsd.h src/lib/gorand.h $(T)/scrypto.o $(HDR)
	$(CC) $(T_CFLAGS) -Wl,--wrap=go_rand_seed -o $@ tests/fmsdmatch.c $(FMSD_SRC) $(T_CRYPTO)

$(T)/hy2wirematch: tests/hy2wirematch.c tests/hy2-frozen.h tests/unit.h src/proto/hysteria2/hy2wire.c src/proto/tls/hpack.c $(T)/scrypto.o $(HDR)
	$(CC) $(T_CFLAGS) -Isrc/proto/hysteria2 -o $@ tests/hy2wirematch.c src/proto/hysteria2/hy2wire.c src/proto/tls/hpack.c $(T_CRYPTO)

HY2C_SRC := src/lib/portpick.c src/proto/hysteria2/hy2conn.c src/proto/hysteria2/hy2wire.c src/proto/tls/hpack.c src/proto/tls/reality.c
$(T)/hy2connmatch: tests/hy2connmatch.c tests/hy2peer.h tests/hy2-frozen.h tests/certgen.h tests/unit.h $(HY2C_SRC) $(T)/quic.o $(T)/qcssl.o $(T)/qcbrutal.o $(T)/certgen.o $(T)/scrypto.o $(HDR)
	$(CC) $(T_CFLAGS) $(QC_TFLAGS) -Isrc/proto/hysteria2 -Wl,--wrap=qc_datagram_slots -o $@ tests/hy2connmatch.c $(HY2C_SRC) $(T)/quic.o $(T)/qcssl.o $(T)/qcbrutal.o $(T)/certgen.o $(SCRATCH_SRC) $(TN_LIB) $(T_CRYPTO)

HY2CHK_SRC := src/lib/portpick.c src/proto/hysteria2/hy2node.c src/proto/hysteria2/hy2run.c src/proto/hysteria2/hy2check.c \
              src/proto/hysteria2/hy2conn.c src/proto/hysteria2/hy2wire.c src/proto/transport/sockmark.c src/proto/tls/roots.c \
              $(CLIENT_SRC)
HY2CHK_WRAP := -Wl,--wrap=tr_sock_prepare -Wl,--wrap=connect -Wl,--wrap=timerfd_settime -Wl,--wrap=__timerfd_settime64 \
               -Wl,--wrap=timerfd_create \
               -Wl,--wrap=qcssl_ctx_client -Wl,--wrap=os_rand_seed -Wl,--wrap=qc_open
$(T)/hy2checkmatch: tests/hy2checkmatch.c tests/hy2peer.h tests/hy2-frozen.h tests/certgen.h tests/svcpeer.h tests/unit.h $(HY2CHK_SRC) \
                    src/proto/transport/trdial.c $(T)/quic.o $(T)/qcssl.o $(T)/qcbrutal.o $(T)/certgen.o $(T)/svcpeer.o $(T)/scrypto.o $(T)/certzip.o $(HDR)
	$(CC) $(T_CFLAGS) $(QC_TFLAGS) -Isrc/proto/hysteria2 $(HY2CHK_WRAP) -o $@ tests/hy2checkmatch.c $(HY2CHK_SRC) \
		$(T)/quic.o $(T)/qcssl.o $(T)/qcbrutal.o $(T)/certgen.o $(T)/svcpeer.o $(T_CERTZIP) $(TN_LIB) $(T_CRYPTO)

HY2DIAL_SRC := src/proto/hysteria2/hy2dial.c src/proto/hysteria2/hy2loss.c $(filter-out src/proto/hysteria2/hy2run.c src/proto/hysteria2/hy2check.c,$(HY2CHK_SRC))
$(T)/hy2dialmatch: tests/hy2dialmatch.c tests/hy2peer.h tests/hy2-frozen.h tests/certgen.h tests/unit.h $(HY2DIAL_SRC) \
                   src/proto/transport/trdial.c $(T)/quic.o $(T)/qcssl.o $(T)/qcbrutal.o $(T)/certgen.o $(T)/scrypto.o $(T)/certzip.o $(HDR)
	$(CC) $(T_CFLAGS) $(QC_TFLAGS) -Isrc/proto/hysteria2 -Wl,--wrap=tr_sock_prepare -Wl,--wrap=connect \
		-Wl,--wrap=qc_stream_consumed -Wl,--wrap=qc_conn_consumed -o $@ tests/hy2dialmatch.c \
		$(HY2DIAL_SRC) $(T)/quic.o $(T)/qcssl.o $(T)/qcbrutal.o $(T)/certgen.o $(T_CERTZIP) $(TN_LIB) $(T_CRYPTO)

$(T)/scryptomatch: tests/scryptomatch.c tests/scrypto-pki.h tests/scrypto-pq.h $(T)/scrypto.o
	$(CC) $(T_CFLAGS) -o $@ tests/scryptomatch.c $(T_CRYPTO)

$(T)/qinitmatch: tests/qinitmatch.c tests/qinit-rfc.h tests/unit.h src/desync/dsyquic.c src/desync/dsyqhdr.c src/desync/dsyquic.h src/desync/dsyhello.c src/desync/dsyhello.h $(T)/scrypto.o
	$(CC) $(T_CFLAGS) -o $@ tests/qinitmatch.c src/desync/dsyquic.c src/desync/dsyqhdr.c src/desync/dsyhello.c $(T_CRYPTO)

DSYQ_SRC := src/desync/dsyquic.c src/desync/dsyqhdr.c src/desync/dsyhello.c src/desync/dsyblob.c src/desync/dsyqgold.c src/desync/dsyqplay.c
$(T)/dsyqplaymatch: tests/dsyqplaymatch.c tests/unit.h $(DSYQ_SRC) src/desync/dsyquic.h src/desync/dsyhello.h src/desync/dsyblob.h src/desync/dsyqgold.h src/desync/dsyqplay.h $(T)/scrypto.o
	$(CC) $(T_CFLAGS) -o $@ tests/dsyqplaymatch.c $(DSYQ_SRC) $(T_CRYPTO)

DSYL_SRC := src/desync/dsylearn.c src/desync/dsyadapter_d1.c src/desync/dsylprobe.c src/desync/dsyquic.c src/desync/dsyqhdr.c src/desync/dsyqplay.c src/desync/dsymem.c src/desync/dsycat.c src/desync/dsyqgold.c $(DESYNC_SRC) src/proto/transport/sockmark.c src/proto/tls/reality.c $(REGDOMAIN_SRC)
$(T)/dsylearnmatch: tests/dsylearnmatch.c tests/unit.h $(DSYL_SRC) src/desync/dsylearn.h src/desync/dsylprobe.h src/desync/dsyquic.h src/desync/dsymem.h src/proto/tls/reality.h $(T)/scrypto.o
	$(CC) $(T_CFLAGS) -o $@ tests/dsylearnmatch.c $(DSYL_SRC) $(T_CRYPTO) -lm

$(T)/hellofreeze: tests/hellofreeze.c tests/chello-frozen.h tests/chello-frozen-pq.h tests/chello-frozen-firefox.h src/proto/tls/reality.c src/proto/tls/reality.h src/lib/scrypto.h $(T)/scrypto.o
	$(CC) $(T_CFLAGS) -o $@ tests/hellofreeze.c $(T_CRYPTO)

$(T)/echmatch: tests/echmatch.c src/proto/tls/ech.c src/proto/tls/reality.c $(T)/scrypto.o $(HDR)
	$(CC) $(T_CFLAGS) -o $@ tests/echmatch.c src/proto/tls/ech.c src/proto/tls/reality.c $(T_CRYPTO)

# vlessmatch includes trdial.c, roots.c and trsec.c (it reaches their static seams).
VLM_SRC := $(filter-out src/proto/transport/trsec.c src/proto/tls/certverify.c,$(CLIENT_SRC)) src/proto/transport/sockmark.c
$(T)/vlessmatch: tests/vlessmatch.c tests/fmrelay.h tests/sdpeer.h $(CLIENT_SRC) src/proto/transport/trdial.c src/proto/transport/sockmark.c src/proto/tls/roots.c \
                 $(T)/certgen.o $(T)/scrypto.o $(T)/certzip.o $(HDR)
	$(CC) $(T_CFLAGS) -DSTEER_HAVE_X509WRITE -Wl,--wrap=sc_wipe -Wl,--wrap=time -Wl,--wrap=__time64 -o $@ tests/vlessmatch.c $(VLM_SRC) $(T)/certgen.o $(T_CERTZIP) $(T_CRYPTO)

$(T)/xconnmatch: tests/xconnmatch.c tests/vlessmatch.c src/proto/vless/ttdial.c tests/fmrelay.h tests/sdpeer.h tests/svcpeer.h $(CLIENT_SRC) src/proto/transport/trdial.c src/proto/transport/sockmark.c \
                 src/proto/tls/roots.c $(T)/certgen.o $(T)/svcpeer.o $(T)/scrypto.o $(T)/certzip.o $(HDR)
	$(CC) $(T_CFLAGS) -DSTEER_HAVE_X509WRITE -Wl,--wrap=sc_wipe -Wl,--wrap=send -Wl,--wrap=fm_grow -Wl,--wrap=malloc -Wl,--wrap=calloc -Wl,--wrap=time -Wl,--wrap=__time64 -o $@ tests/xconnmatch.c \
		$(VLM_SRC) src/proto/vless/ttdial.c $(T)/certgen.o $(T)/svcpeer.o $(T_CERTZIP) $(T_CRYPTO)

$(T)/svcurlmatch: tests/svcurlmatch.c ../backend-c/tests/unit/checkurl_vectors.h src/proto/svcurl.c $(HDR)
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -o $@ tests/svcurlmatch.c src/proto/svcurl.c -lpthread
$(T)/tlsiomatch: tests/tlsiomatch.c tests/certgen.h tests/unit.h $(CLIENT_SRC) src/proto/transport/trdial.c src/proto/transport/sockmark.c src/proto/tls/roots.c \
                 $(T)/certgen.o $(T)/scrypto.o $(T)/certzip.o $(HDR)
	$(CC) $(T_CFLAGS) $(TW_FLAGS) -o $@ tests/tlsiomatch.c $(CLIENT_SRC) src/proto/transport/trdial.c src/proto/transport/sockmark.c src/proto/tls/roots.c \
		$(T)/certgen.o $(T_CERTZIP) $(T_CRYPTO)

$(T)/svcpeer.o: tests/svcpeer.c tests/svcpeer.h tests/certgen.h $(TW_LIB)
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) $(TW_FLAGS) -c $< -o $@

$(T)/probematch: tests/probematch.c tests/svcpeer.h $(CLIENT_SRC) src/proto/transport/trdial.c src/proto/transport/sockmark.c src/proto/tls/roots.c $(T)/scrypto.o $(T)/certzip.o $(T)/certgen.o $(T)/svcpeer.o $(HDR)
	$(CC) $(T_CFLAGS) -Wl,--wrap=transport_open -Wl,--wrap=transport_read -o $@ tests/probematch.c $(CLIENT_SRC) src/proto/transport/sockmark.c src/proto/tls/roots.c $(T)/svcpeer.o $(T)/certgen.o $(T_CERTZIP) $(T_CRYPTO)

CK_WRAP := -Wl,--wrap=tr_h1_last_status -Wl,--wrap=h2_last_status -Wl,--wrap=tls13_verify_code
$(T)/ckmatch: tests/ckmatch.c $(CLIENT_SRC) src/proto/transport/trdial.c src/proto/transport/sockmark.c src/proto/tls/roots.c $(T)/scrypto.o $(T)/certzip.o $(HDR)
	$(CC) $(T_CFLAGS) -Isrc/proto/hysteria2 -Isrc/proto/quic $(CK_WRAP) -o $@ tests/ckmatch.c $(CLIENT_SRC) src/proto/transport/trdial.c src/proto/transport/sockmark.c src/proto/tls/roots.c $(T_CERTZIP) $(T_CRYPTO)

$(T)/probetgtmatch: tests/probetgtmatch.c ../backend-c/tests/unit/checkurl_vectors.h src/desync/dsyhello.c $(CLIENT_SRC) src/proto/transport/trdial.c src/proto/transport/sockmark.c src/proto/tls/roots.c $(T)/scrypto.o $(T)/certzip.o $(HDR)
	$(CC) $(T_CFLAGS) -o $@ tests/probetgtmatch.c src/desync/dsyhello.c $(CLIENT_SRC) src/proto/transport/trdial.c src/proto/transport/sockmark.c src/proto/tls/roots.c $(T_CERTZIP) $(T_CRYPTO)

$(T)/takematch: tests/takematch.c src/proto/vless/vldial.c $(CLIENT_SRC) src/proto/transport/sockmark.c $(T)/scrypto.o $(T)/certzip.o $(HDR)
	$(CC) $(T_CFLAGS) -o $@ tests/takematch.c src/proto/vless/vldial.c $(TUNNEL_SRC) src/desync/dsyqhdr.c $(CLIENT_SRC) \
		src/ctlinb.c src/ctlnodes.c src/proto/transport/trdial.c src/proto/transport/sockmark.c src/proto/tls/roots.c $(T_CERTZIP) $(T_CRYPTO)

$(T)/xudpmatch: tests/xudpmatch.c src/proto/vless/vldial.c $(CLIENT_SRC) src/proto/transport/sockmark.c $(T)/scrypto.o $(T)/certzip.o $(HDR)
	$(CC) $(T_CFLAGS) -o $@ tests/xudpmatch.c $(TUNNEL_SRC) src/desync/dsyqhdr.c $(CLIENT_SRC) \
		src/ctlinb.c src/ctlnodes.c src/proto/transport/trdial.c src/proto/transport/sockmark.c src/proto/tls/roots.c $(T_CERTZIP) $(T_CRYPTO)

# -- probes for the interop scripts (a real server on the other side) --

$(T)/vencprobe: tests/vencprobe.c $(CLIENT_SRC) src/proto/transport/sockmark.c $(T)/scrypto.o $(T)/certzip.o $(HDR)
	$(CC) $(T_CFLAGS) -o $@ tests/vencprobe.c $(CLIENT_SRC) src/proto/transport/trdial.c src/proto/transport/sockmark.c \
		src/proto/tls/roots.c $(T_CERTZIP) $(T_CRYPTO)

$(T)/xudpprobe: tests/xudpprobe.c src/proto/vless/vldial.c $(CLIENT_SRC) src/proto/transport/sockmark.c $(T)/scrypto.o $(T)/certzip.o $(HDR)
	$(CC) $(T_CFLAGS) -o $@ tests/xudpprobe.c src/proto/vless/vldial.c $(CLIENT_SRC) \
		src/proto/transport/trdial.c src/proto/transport/sockmark.c src/proto/tls/roots.c $(T_CERTZIP) $(T_CRYPTO)

$(T)/h2tap: tests/h2tap.c tests/hpackread.h $(T)/scrypto.o
	$(CC) $(T_CFLAGS) -o $@ tests/h2tap.c $(T_CRYPTO)

HY2P_SRC := src/lib/portpick.c src/proto/tls/hpack.c src/proto/tls/reality.c src/lib/osrand.c src/proto/transport/sockmark.c $(SCRATCH_SRC)
$(T)/hy2probe: tests/hy2probe.c $(O)/quic.o $(O)/qcssl.o $(O)/qcbrutal.o $(O)/hy2wire.o $(O)/hy2conn.o $(O)/hy2run.o $(O)/scrypto.o $(HY2P_SRC) $(HDR)
	@mkdir -p $(T)
	$(CC) $(T_CFLAGS) -Isrc/proto/quic -Isrc/proto/hysteria2 -o $@ tests/hy2probe.c $(O)/quic.o $(O)/qcssl.o $(O)/qcbrutal.o \
		$(O)/hy2wire.o $(O)/hy2conn.o $(O)/hy2run.o $(HY2P_SRC) $(O)/scrypto.o $(NGTCP2_LIB) $(WOLFSSL_LIB) $(LDFLAGS) -lpthread

interop: $(T)/vencprobe $(T)/xudpprobe $(T)/h2tap $(T)/hy2probe $(T)/ttlinkmatch $(O)/tunvless
	BUILD=$(T) sh tests/venc.sh
	BUILD=$(T) sh tests/xudp.sh
	BUILD=$(T) sh tests/ech.sh
	TUNVLESS=$(O)/tunvless H2TAP=$(T)/h2tap sh tests/run-xray.sh
	HY2PROBE=$(T)/hy2probe sh tests/hy2.sh
	TUNVLESS=$(O)/tunvless sh tests/hy2-tun.sh
	TTLINKMATCH=$(T)/ttlinkmatch TTHARNESS_TARGET=$(O)/ttharness sh tests/tt-links.sh
	TUNVLESS=$(O)/tunvless TTENDPOINT=$(O)/ttendpoint/release/trusttunnel_endpoint sh tests/tt-tun.sh
	TUNVLESS=$(O)/tunvless TTENDPOINT=$(O)/ttendpoint/release/trusttunnel_endpoint sh tests/svc-tun.sh

speed: $(T)/hy2probe $(O)/tunvless
	TUNVLESS=$(O)/tunvless HY2PROBE=$(T)/hy2probe sh tests/hy2-speed.sh

desync2-boot-test: $(O)/tunvless
	TUNVLESS=$(O)/tunvless sh tests/desync2-boot.sh

desync2-e2e: $(O)/tunvless
	D2_ARTIFACT_DIR=$(O)/artifacts/all TUNVLESS=$(O)/tunvless sh tests/desync2/run-netns.sh all

desync2-raw-e2e: $(O)/tunvless
	D2_ARTIFACT_DIR=$(O)/artifacts/raw-all TUNVLESS=$(O)/tunvless sh tests/desync2/run-raw-netns.sh all

e2e: $(O)/tunvless $(T)/dsyplay $(T)/dsymempre
	TUNVLESS=$(O)/tunvless sh tests/run-tunnel.sh
	TUNVLESS=$(O)/tunvless sh tests/run-tunnel.sh 3
	TUNVLESS=$(O)/tunvless sh tests/run-udp.sh
	TUNVLESS=$(O)/tunvless sh tests/run-tunnel-fin.sh
	TUNVLESS=$(O)/tunvless sh tests/rcvwnd.sh
	TUNVLESS=$(O)/tunvless sh tests/tun-mss.sh
	TUNVLESS=$(O)/tunvless sh tests/sigpipe.sh
	SIGPIPE_CHAIN=1 TUNVLESS=$(O)/tunvless sh tests/sigpipe.sh
	TUNVLESS=$(O)/tunvless sh tests/chain-cache.sh
	TUNVLESS=$(O)/tunvless sh tests/routes.sh
	TUNVLESS=$(O)/tunvless sh tests/failover.sh
	TUNVLESS=$(O)/tunvless sh tests/refill.sh
	TUNVLESS=$(O)/tunvless sh tests/control.sh
	TUNVLESS=$(O)/tunvless DSYMEMPRE=$(T)/dsymempre sh tests/desync-dial.sh
	TUNVLESS=$(O)/tunvless DSYMEMPRE=$(T)/dsymempre sh tests/desync-fallback.sh
	TUNVLESS=$(O)/tunvless sh tests/desync-pin.sh
	TUNVLESS=$(O)/tunvless sh tests/tlsrss.sh
	sh tests/run-tun-gso.sh
	DSYPLAY=$(T)/dsyplay sh tests/desync-tcp.sh

clean:
	rm -rf $(O)

distclean: clean
	rm -rf $(WOLFSSL_SRC) $(ZLIB_SRC) $(BROTLI_SRC) $(ZSTD_SRC) $(NGTCP2_SRC)

FORCE:
