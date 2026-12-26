#!/usr/bin/env bash
# Build OpenSSL (3.5+ has ML-DSA in the default provider) and SoftHSMv2 with
# --enable-mldsa into PREFIX_OSSL / PREFIX_SOFTHSM, leaving the system OpenSSL
# alone. Used by CI's HSM job; works on Ubuntu 24.04 with build-essential,
# autoconf, automake, libtool, pkg-config, libsqlite3-dev installed.
set -euo pipefail
OSSL_TAG="${OSSL_TAG:-openssl-3.6.5}"
SOFTHSM_REF="${SOFTHSM_REF:-ad79831aee06c4c6bde13c3f14d9cc6c4913281f}"  # SoftHSMv2 main, 2026-12-09 (2.7.0)
PREFIX_OSSL="${PREFIX_OSSL:-/opt/ossl36}"
PREFIX_SOFTHSM="${PREFIX_SOFTHSM:-/opt/softhsm-pqc}"
SRC="${SRC:-$(mktemp -d)}"
JOBS="$(nproc)"
# sudo only when the prefix isn't writable (CI builds under $HOME so the
# result can be cached and restored at the same path the rpath points to).
as_root() { if [ -w "$(dirname "$1")" ]; then "${@:2}"; else sudo "${@:2}"; fi; }
mkdir -p "$(dirname "$PREFIX_OSSL")" "$(dirname "$PREFIX_SOFTHSM")" 2>/dev/null || true

cd "$SRC"
if [ ! -x "$PREFIX_OSSL/bin/openssl" ]; then
  git clone --depth 1 --branch "$OSSL_TAG" https://github.com/openssl/openssl.git openssl
  (cd openssl && ./Configure --prefix="$PREFIX_OSSL" --libdir=lib shared no-tests \
     && make -j"$JOBS" >/dev/null && as_root "$PREFIX_OSSL" make install_sw >/dev/null)
fi
if [ ! -f "$PREFIX_SOFTHSM/lib/softhsm/libsofthsm2.so" ]; then
  git clone https://github.com/softhsm/SoftHSMv2.git softhsm
  cd softhsm && git checkout -q "$SOFTHSM_REF"
  sh autogen.sh >/dev/null
  LDFLAGS="-Wl,-rpath,$PREFIX_OSSL/lib" ./configure --prefix="$PREFIX_SOFTHSM" \
    --with-crypto-backend=openssl --with-openssl="$PREFIX_OSSL" \
    --enable-mldsa --disable-gost --with-objectstore-backend-db | tee configure.log | grep -i "ml-dsa"
  grep -q "checking for ML-DSA support... yes" configure.log
  make -j"$JOBS" >/dev/null && as_root "$PREFIX_SOFTHSM" make install >/dev/null
fi
LD_LIBRARY_PATH="$PREFIX_OSSL/lib" "$PREFIX_OSSL/bin/openssl" version
echo "PKCS#11 module: $PREFIX_SOFTHSM/lib/softhsm/libsofthsm2.so"
