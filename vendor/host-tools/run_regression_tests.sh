#!/usr/bin/env bash
set -euo pipefail
SDK=${1:?pass the installed native SDK root}
PROJ=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
TEMP=$(mktemp -d)
trap 'rm -rf "$TEMP"' EXIT
cd "$PROJ"
COMMON=(-std=c++20 -I. "-I$SDK/host/include")
SRC=(proto/sha256.cc proto/deviceid.cc proto/lz4block.cc proto/bep.cc proto/discovery.cc)
g++ "${COMMON[@]}" -idirafter "$SDK/include" vendor/host-tools/test_share_storage.cc \
  proto/bep.cc proto/lz4block.cc "$SDK/host/lib/libsymbian_host.a" -o "$TEMP/test_share"
"$TEMP/test_share"
g++ "${COMMON[@]}" "-I$SDK/source/mbedtls-symbian/include" -DMBEDTLS_STATIC \
  '-DMBEDTLS_USER_CONFIG_FILE="symbian_mbedtls/config.h"' -DMBEDTLS_SSL_PROTO_TLS1_3 \
  vendor/host-tools/test_crypto_startup.cc "$SDK/host/lib/libsymbian_host.a" -o "$TEMP/test_crypto_startup"
"$TEMP/test_crypto_startup"
g++ "${COMMON[@]}" vendor/host-tools/test_config_files.cc "$SDK/host/lib/libsymbian_host.a" -o "$TEMP/test_config_files"
"$TEMP/test_config_files"
g++ "${COMMON[@]}" vendor/host-tools/test_proto.cc "${SRC[@]}" "$SDK/host/lib/libsymbian_host.a" -o "$TEMP/test_proto"
"$TEMP/test_proto"
g++ "${COMMON[@]}" vendor/host-tools/test_session.cc "${SRC[@]}" proto/session.cc "$SDK/host/lib/libsymbian_host.a" -o "$TEMP/test_session"
"$TEMP/test_session"
