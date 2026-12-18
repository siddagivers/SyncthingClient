#!/usr/bin/env bash
# run_host_test.sh - one-command end-to-end verification of the Symbian
# Syncthing client's protocol code against the real Syncthing daemon.
#
# Recreates the whole test environment (it lives under /tmp and survives
# environment resets only via this script):
#
#   1. Rebuilds host tools (unit tests, discovery beacon, session harness)
#   2. Runs protocol unit tests (SHA-256, device ID, protobuf, LZ4, framing,
#      local discovery packet format)
#   3. Starts a headless Syncthing v2.2.0 test instance with the stable test
#      identity (vendor/host-tools/test-identity/) and local discovery enabled
#   4. LOCAL DISCOVERY TEST: sends the exact beacon packet the phone app
#      sends and asserts Syncthing registers the phone's device ID and fires
#      DeviceDiscovered
#   5. SESSION TEST: TLS bridge (phone identity) + host_main (the exact
#      session code that ships on the phone); asserts Syncthing dials in,
#      hello/ClusterConfig/index exchange, block request served, and the
#      test file lands byte-identical in Syncthing's synced folder
#
# Usage: ./run_host_test.sh [--keep-running]
# Exit code 0 = all checks passed.
set -u -o pipefail

PROJ="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TOY=/tmp/opencode/toy
TESTDIR=/tmp/opencode/st-test
HOME_DIR="$TESTDIR/home"
SYNCED="$TESTDIR/synced"
SHARE="$TESTDIR/phone-shared"
ST_BIN_DIR=/tmp/opencode/syncthing-linux-amd64-v2.2.0
ST_BIN="$ST_BIN_DIR/syncthing"
ST_VERSION=v2.2.0
CACHE_DIR="$HOME/.cache/syncthing-host-test"
PHONE_ID="6UPM5TM-S7Q5AWK-3QO22FQ-KADEBBM-CDCDMP7-LRTTUWH-OSKG4Y2-4J7NJAQ"
SDK=/ai/docker-migration/runtime/apps/opencode/build-tools/symbian/sdk
KEEP_RUNNING=0
[[ "${1:-}" == "--keep-running" ]] && KEEP_RUNNING=1

PASS=0
FAIL=0
ok()   { echo "  [OK]   $1"; PASS=$((PASS+1)); }
bad()  { echo "  [FAIL] $1"; FAIL=$((FAIL+1)); }
step() { echo "== $1"; }

cleanup() {
  [[ -f "$TESTDIR/syncthing.pid" ]] && kill "$(cat "$TESTDIR/syncthing.pid")" 2>/dev/null
  # Syncthing's monitor may leave an orphaned child; kill the whole test instance.
  pkill -f "syncthing serve --home=$TESTDIR/home" 2>/dev/null
  pkill -f "host_main 22001" 2>/dev/null
  pkill -f "bridge.py 22000" 2>/dev/null
  return 0
}
if [[ "$KEEP_RUNNING" == 0 ]]; then
  trap cleanup EXIT
else
  cleanup 2>/dev/null
fi

# ---- 0. Dependencies -----------------------------------------------------------
step "Checking dependencies"
command -v python3 >/dev/null || { echo "python3 missing"; exit 1; }
command -v openssl >/dev/null || { echo "openssl missing"; exit 1; }
command -v g++ >/dev/null || { echo "g++ missing"; exit 1; }
[[ -d "$SDK" ]] || { echo "SDK missing at $SDK"; exit 1; }
ok "python3, openssl, g++, SDK present"

# ---- 1. Test identity -----------------------------------------------------------
step "Rebuilding test identity"
mkdir -p "$TOY"
# Phone identity: extracted from the embedded header (stable device ID).
python3 - "$PROJ" "$TOY" <<'EOF'
import re, sys
proj, toy = sys.argv[1], sys.argv[2]
hdr = open(f"{proj}/embedded/identity.h").read()
for fname, name in [("phone.crt", "kPhoneCertPem"), ("phone.key", "kPhoneKeyPem")]:
    m = re.search(name + r' = R"PEM\((.*?)\)PEM"', hdr, re.S)
    if not m:
        sys.exit(f"cannot extract {name} from identity.h")
    open(f"{toy}/{fname}", "w").write(m.group(1))
EOF
openssl x509 -in "$TOY/phone.crt" -inform PEM -outform DER -out "$TOY/phone.der" || exit 1
# ST identity: stable throwaway pair from the repo.
cp "$PROJ/vendor/host-tools/test-identity/st.crt" \
   "$PROJ/vendor/host-tools/test-identity/st.key" \
   "$PROJ/vendor/host-tools/test-identity/st.der" "$TOY/" || exit 1
GOT_ID="$(python3 "$PROJ/vendor/host-tools/deviceid.py" "$TOY/phone.der" | sed 's/^.*: //')"
if [[ "$GOT_ID" == "$PHONE_ID" ]]; then
  ok "phone device ID stable: $GOT_ID"
else
  bad "phone device ID changed! got $GOT_ID expected $PHONE_ID"
  echo "   identity.h and the app must be regenerated before shipping."
  exit 1
fi

# ---- 2. Syncthing binary --------------------------------------------------------
step "Ensuring Syncthing $ST_VERSION binary"
if [[ ! -x "$ST_BIN" ]]; then
  if [[ -x "$CACHE_DIR/syncthing" ]]; then
    mkdir -p "$ST_BIN_DIR" && cp "$CACHE_DIR/syncthing" "$ST_BIN"
  else
    echo "  downloading $ST_VERSION (~35 MB)..."
    curl -sL -o /tmp/opencode/st-dl.tar.gz \
      "https://github.com/syncthing/syncthing/releases/download/$ST_VERSION/syncthing-linux-amd64-$ST_VERSION.tar.gz" || exit 1
    tar xzf /tmp/opencode/st-dl.tar.gz -C /tmp/opencode || exit 1
    rm -f /tmp/opencode/st-dl.tar.gz
  fi
fi
[[ -x "$ST_BIN" ]] || { echo "cannot obtain syncthing binary"; exit 1; }
mkdir -p "$CACHE_DIR" && cp -f "$ST_BIN" "$CACHE_DIR/syncthing" 2>/dev/null
ok "$("$ST_BIN" --version 2>/dev/null | head -1)"

# ---- 3. Build host tools + unit tests -------------------------------------------
step "Building host tools"
CXXFLAGS=(-std=c++20 "-I$PROJ" "-I$SDK/host/include")
LIBS=("$SDK/host/lib/libsymbian_host.a")
SRCS=("$PROJ/proto/sha256.cc" "$PROJ/proto/deviceid.cc" "$PROJ/proto/lz4block.cc"
      "$PROJ/proto/bep.cc" "$PROJ/proto/discovery.cc" "$PROJ/proto/session.cc")
g++ "${CXXFLAGS[@]}" "$PROJ/vendor/host-tools/test_proto.cc" \
    "$PROJ/proto/sha256.cc" "$PROJ/proto/deviceid.cc" "$PROJ/proto/lz4block.cc" \
    "$PROJ/proto/bep.cc" "$PROJ/proto/discovery.cc" "${LIBS[@]}" \
    -o "$TOY/test_proto" || exit 1
g++ "${CXXFLAGS[@]}" "$PROJ/vendor/host-tools/disco_beacon.cc" \
    "$PROJ/proto/discovery.cc" "$PROJ/proto/sha256.cc" "$PROJ/proto/deviceid.cc" \
    "${LIBS[@]}" -o "$TOY/disco_beacon" || exit 1
g++ "${CXXFLAGS[@]}" "$PROJ/vendor/host-tools/host_main.cc" "${SRCS[@]}" "${LIBS[@]}" \
    -o "$TOY/host_main" || exit 1
ok "test_proto, disco_beacon, host_main built"

step "Running protocol unit tests"
if "$TOY/test_proto"; then
  ok "unit tests"
else
  bad "unit tests"
  exit 1
fi

# ---- 4. Test Syncthing instance --------------------------------------------------
step "Setting up headless Syncthing test instance"
rm -rf "$TESTDIR"
mkdir -p "$TESTDIR"
python3 "$PROJ/vendor/host-tools/st_setup.py" >/dev/null 2>&1 || {
  echo "st_setup.py failed"; python3 "$PROJ/vendor/host-tools/st_setup.py"; exit 1; }
# Enable local discovery (st_setup disables it for quiet session tests).
python3 - "$HOME_DIR/config.xml" <<'EOF'
import sys, xml.etree.ElementTree as ET
p = sys.argv[1]
t = ET.parse(p); r = t.getroot()
el = r.find("options/localAnnounceEnabled")
if el is not None: el.text = "true"
t.write(p, xml_declaration=False, encoding="unicode")
EOF
ok "test instance configured (phone device + folder + local discovery on)"

# ---- 5. Start Syncthing ----------------------------------------------------------
step "Starting Syncthing (DEBUG logging)"
rm -f "$TESTDIR/syncthing.log"
STNODEFAULTFOLDER=1 setsid nohup "$ST_BIN" serve --home="$HOME_DIR" --no-browser \
  --log-level=DEBUG >> "$TESTDIR/syncthing.log" 2>&1 < /dev/null &
echo $! > "$TESTDIR/syncthing.pid"
for i in $(seq 1 20); do
  grep -q "Starting syncthing\|Upgrade to learn" "$TESTDIR/syncthing.log" 2>/dev/null && break
  sleep 1
done
grep -q "local broadcast discovery" "$TESTDIR/syncthing.log" && ok "Syncthing up, local discovery listening" \
  || { bad "Syncthing did not start local discovery"; tail -5 "$TESTDIR/syncthing.log"; exit 1; }

# ---- 6. Local discovery test -----------------------------------------------------
step "LOCAL DISCOVERY TEST (beacon -> real Syncthing receiver)"
BEACON_OUT="$("$TOY/disco_beacon" "$TOY/phone.der" "tcp://127.0.0.1:22000" 127.0.0.1)"
echo "$BEACON_OUT" | sed 's/^/  /'
sleep 3
if grep -q "Registering addresses for $PHONE_ID" "$TESTDIR/syncthing.log"; then
  ok "Syncthing registered the phone's announced addresses"
else
  bad "no 'Registering addresses for <phone id>' in Syncthing log"
fi
if grep -q "DeviceDiscovered.*$PHONE_ID" "$TESTDIR/syncthing.log"; then
  ok "DeviceDiscovered event fired with the announced address"
else
  bad "no DeviceDiscovered event for the phone"
fi

# ---- 7. BEP session test ---------------------------------------------------------
step "BEP SESSION TEST (TLS bridge + session harness)"
mkdir -p "$SHARE"
echo "hello from symbian phone test $(date)" > "$SHARE/testfile.txt"
rm -f "$TOY/bridge.log" "$TOY/host.log"
setsid nohup python3 "$PROJ/vendor/host-tools/bridge.py" 22000 22001 \
  "$TESTDIR/peer_id.bin" >> "$TOY/bridge.log" 2>&1 < /dev/null &
setsid nohup "$TOY/host_main" 22001 "$SHARE" symbiantest "$TESTDIR/peer_id.bin" \
  >> "$TOY/host.log" 2>&1 < /dev/null &
sleep 2
# Syncthing retries dialing every ~20 s; give it up to 60 s.
SERVED=0
for i in $(seq 1 30); do
  grep -q "Served request" "$TOY/host.log" 2>/dev/null && { SERVED=1; break; }
  sleep 2
done
if [[ "$SERVED" == 1 ]]; then
  ok "Syncthing dialed in over TLS and our session served a block request"
else
  bad "no block request served within 60 s"
  echo "--- bridge.log ---"; tail -5 "$TOY/bridge.log" | sed 's/^/  /'
  echo "--- host.log ---";   tail -8 "$TOY/host.log"   | sed 's/^/  /'
fi
if grep -q "tls=TLSv1.3 alpn=bep/1.0" "$TOY/bridge.log"; then
  ok "TLS 1.3 + ALPN bep/1.0 negotiated"
else
  bad "TLS/ALPN not as expected"
fi
sleep 2
if [[ -f "$SYNCED/testfile.txt" ]] && cmp -s "$SHARE/testfile.txt" "$SYNCED/testfile.txt"; then
  ok "file synced phone -> Syncthing, byte-identical"
else
  bad "testfile.txt missing or different in $SYNCED"
fi
if grep -q "completion:100" "$TESTDIR/syncthing.log"; then
  ok "Syncthing reports folder completion 100%"
else
  bad "no 100% completion in Syncthing log"
fi

# ---- Summary ---------------------------------------------------------------------
echo
echo "============================================"
echo "  PASS: $PASS   FAIL: $FAIL"
echo "============================================"
if [[ "$FAIL" != 0 ]]; then
  echo "Syncthing log: $TESTDIR/syncthing.log"
  echo "Host log:      $TOY/host.log"
  exit 1
fi
echo "ALL HOST TESTS PASSED"
[[ "$KEEP_RUNNING" == 1 ]] && echo "(--keep-running: Syncthing left running, pid $(cat "$TESTDIR/syncthing.pid"))"
exit 0