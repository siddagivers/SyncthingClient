#!/usr/bin/env python3
"""TLS bridge: real Syncthing <-> host C++ session harness.

Topology:
  syncthing (TLS client, dials in)  ->  this bridge (TLS server)  ->  plain TCP
  ->  host_main (runs the exact BEP session code that ships on the phone)

The bridge mirrors the Symbian app's TLS setup exactly:
  - server identity: phone.crt / phone.key (embedded in the app)
  - client required + verified against st.crt (the test Syncthing's identity)
  - TLS 1.3 minimum, ALPN bep/1.0 offered/accepted
  - peer certificate DER -> device ID printed (same check Syncthing does)

Usage: bridge.py [listen-port=22000] [target-port=22001] [peer-id-file]

The peer-id-file receives the peer's raw 32-byte device ID (SHA-256 of the
peer TLS certificate DER) on every connection, written atomically before the
harness is dialed, so host_main can put it into its ClusterConfig.
"""
import hashlib
import os
import socket
import ssl
import sys
import threading

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from deviceid import device_id_string  # noqa: E402

TOY = "/tmp/opencode/toy"
LISTEN_PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 22000
TARGET_PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 22001
PEER_ID_FILE = (sys.argv[3] if len(sys.argv) > 3
                else "/tmp/opencode/st-test/peer_id.bin")


def log(msg):
    print(f"[bridge] {msg}", flush=True)


def pump(src, dst, label):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                log(f"{label}: EOF after pump")
                break
            dst.sendall(data)
    except (ConnectionResetError, BrokenPipeError, OSError) as exc:
        log(f"{label}: pump ended: {exc}")
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def handle(conn, peer_addr):
    try:
        tls = ctx.wrap_socket(conn, server_side=True)
    except ssl.SSLError as exc:
        log(f"TLS handshake FAILED from {peer_addr}: {exc}")
        conn.close()
        return
    except OSError as exc:
        log(f"connection error from {peer_addr}: {exc}")
        conn.close()
        return

    der = tls.getpeercert(binary_form=True)
    dev_id = device_id_string(der) if der else "(no peer cert!)"
    log(f"peer connected from {peer_addr}: device={dev_id} "
        f"tls={tls.version()} alpn={tls.selected_alpn_protocol()} "
        f"cipher={tls.cipher()[0]}")

    if not der:
        log("no peer certificate - cannot compute device ID, refusing")
        tls.close()
        conn.close()
        return

    # Hand the raw 32-byte device ID to host_main out-of-band (the harness
    # speaks plain TCP and never sees the certificate). Write atomically so
    # a concurrent accept never reads a partial file.
    raw_id = hashlib.sha256(der).digest()
    tmp_path = PEER_ID_FILE + ".tmp"
    with open(tmp_path, "wb") as f:
        f.write(raw_id)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp_path, PEER_ID_FILE)

    try:
        up = socket.create_connection(("127.0.0.1", TARGET_PORT), timeout=10)
    except OSError as exc:
        log(f"cannot reach harness on {TARGET_PORT}: {exc}")
        tls.close()
        return
    # create_connection's timeout persists on the socket; clear it or the
    # pump threads die after 10s and tear down a perfectly good connection.
    up.settimeout(None)

    t1 = threading.Thread(target=pump, args=(tls, up, "st->cpp"), daemon=True)
    t2 = threading.Thread(target=pump, args=(up, tls, "cpp->st"), daemon=True)
    t1.start()
    t2.start()
    t1.join()
    t2.join()
    for sock in (tls, up):
        try:
            sock.close()
        except OSError:
            pass
    log("connection closed")


ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
ctx.load_cert_chain(f"{TOY}/phone.crt", f"{TOY}/phone.key")
ctx.load_verify_locations(f"{TOY}/st.crt")
ctx.verify_mode = ssl.CERT_REQUIRED
try:
    ctx.set_alpn_protocols(["bep/1.0"])
except NotImplementedError:
    pass

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", LISTEN_PORT))
srv.listen(4)
log(f"listening on 127.0.0.1:{LISTEN_PORT}, forwarding to 127.0.0.1:{TARGET_PORT}")

while True:
    conn, addr = srv.accept()
    threading.Thread(target=handle, args=(conn, addr), daemon=True).start()
