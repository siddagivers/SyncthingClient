# Syncthing Client for Symbian Belle / Anna (ARMv6)

**0.5.1 experimental direct-connect build.** This is a native Symbian C++ BEP client, not the Android wrapper or a port of Syncthing's entire Go daemon. The Android fork runs a native Syncthing process and manages its lifecycle; on Symbian we implement the WLAN/TCP/TLS/BEP layers directly.

## First installation on Nokia N8

1. Install the signed development SIS. If Symbian rejects upgrading because the signer differs from the old test package, exit and uninstall only the old application; back up shared data first. Do not remove `C:\SyncthingShare` or an existing phone identity.
2. On the PC, open Syncthing → Actions → Show ID and copy the full Device ID. Identify the LAN IPv4 address and TCP sync port. The web interface uses a separate port. This SDK supports ECDSA/RSA certificates. Ed25519 certificates still require a different TLS implementation.
3. Run this from the repository with Python 3 and OpenSSL. Substitute your PC address, full ID (eight groups of seven) and shared folder ID.

   ```sh
   python3 vendor/host-tools/configure_phone.py \
     --server 192.168.1.100 \
     --peer-id 'PASTE-FULL-PC-DEVICE-ID-HERE' \
     --folder symbiantest \
     --output ./SyncthingConfig
   ```

   Each new configuration gets a unique ECDSA P-256 phone identity. Reuse the same output directory to keep the phone identity across upgrades. Keep `phone.key` private and backed up. Exclude the whole directory from version control and synchronization.
4. Copy `settings.txt`, `phone.crt` and `phone.key` into `C:\SyncthingConfig\` on the Nokia. The app verifies the SHA-256 digest of the actual server certificate against `peer_id`. An invalid or duplicate ID stops setup. When `peer_id` is set, any old `peer.crt` is ignored. For legacy configurations without `peer_id`, use `--peer-cert /path/to/cert.pem` in place of `--peer-id ...` and also copy the generated `peer.crt`. Never copy the PC's private key or use the GUI certificate.

   ```ini
   server=192.168.1.100
   port=22000
   folder=symbiantest
   iap=0
   peer_id=PASTE-FULL-PC-DEVICE-ID-HERE
   ```

   `iap=0` asks the phone to choose a WLAN access point. If a valid numeric WLAN IAP ID is known, set it here for unattended reconnects. An IAP is not the Wi-Fi password, SSID or IP address. Start with a manually connected WLAN and an unlocked screen.
5. Add the printed **Phone device ID** to Syncthing as a remote device. It is the phone that dials the server, so no TCP listener or discovery on the phone is needed. Share a small, otherwise empty **Send & Receive** folder with the same folder ID. Allow the server's TCP sync port (normally 22000) on the trusted LAN firewall. Do not open the management GUI port or disable the firewall.
6. Launch the Nokia application, select WLAN, and watch the log. It should show `WLAN: connection active`, `TCP connected; local IP ...`, `TLS verified: ... bep/1.0`, `Peer ClusterConfig confirmed`, `Sent index`. Try copying one small text file to `C:\SyncthingShare\` and a different small text file into the desktop folder. Keep the phone's clock correct for certificate validation.

### Diagnostics (the new connection path)

- WLAN Start error: access point selection, association, password, WLAN availability. The native `RConnection` owns an explicit WLAN connection and is kept open between TCP retries; it is not dependent on Open C/UDP discovery.
- TCP connect error before TLS: server IP/port, WLAN routing/AP isolation, firewall or listener. A bind error `-14` for the *old inbound listener* is irrelevant in direct mode.
- TLS error: wrong PC Device ID or legacy `peer.crt`, wrong/mismatched phone cert/key, unsupported certificate algorithm, incorrect device time, missing secure native RNG or rejected remote device. Check the server logs and compare Device IDs. The secure RNG uses `TRandom::SecureRandomL`; the SDK cannot catch native leaves, so an RNG failure may terminate the test process instead of silently using weak entropy.
- BEP folder error: confirm exact folder ID and both device IDs in sharing configuration. The client sends a primary ClusterConfig and now waits for the matching peer primary ClusterConfig before its index.
- Screen off: connection ownership and reconnect run on a worker; this build does **not** disable Symbian WLAN power-saving globally or guarantee connectivity during suspend. Test awake first, then screen off and wake. For repeatable diagnosis note which last log line and error number appear.

## Sync status and limitations

- This implementation supports file upload and download, SHA-256 checks per received block, temporary-file staging, cached version metadata, periodic rescan, and non-conflicting file updates. An existing locally altered file is not intentionally overwritten; concurrent versions are logged for manual resolution. No explicit deletion/tombstone propagation, no symlink support, and no promised empty-directory replication. Use a disposable test folder, not a production folder. The Symbian FAT filesystem is case-insensitive; files >2 GiB and very large index/block messages are unsupported. Hidden files/dirs are skipped. The share path remains `C:\SyncthingShare\`.
- The client uses pinned device certificates and mutual TLS (TLS 1.2/1.3, ALPN `bep/1.0`) in **outbound** direct mode. It will not accept an invalid/missing configuration and silently fall back to the shared embedded test identity. The old inbound discovery code remains for reference only; direct mode does not start it.
- Certificate/private key live in a user-readable directory on the test device. Protect the phone and its backup; production deployment should use the application's private data cage.
- Native WLAN, native random DLL, TLS and storage APIs must still be verified on a real N8. This release is not a full Syncthing daemon replacement.

## Build and verification

SDK 0.3.0 with EKA2 ARM EABI streams, storage, timer and Mbed TLS libraries. Set `sdk-location.json` to your installed SDK. On the original development machine:

```sh
symbian app build --project .
symbian package --project . --artifact .symbian/build/syncthing_client.exe
symbian signing sign --identity dev-local --destination .symbian/package/syncthing_client_signed.sis .symbian/package/syncthing_client.sis
```

The `dev-local` signing identity is machine-specific. For fresh development signing, create one with `symbian signing create --identity dev-local --common-name 'Syncthing development'`.

Host codec unit tests and scripted session regression tests:

```sh
SDK=/ai/docker-migration/runtime/apps/opencode/build-tools/symbian/sdk
bash vendor/host-tools/run_regression_tests.sh "$SDK"
```

The older `vendor/host-tools/run_host_test.sh` is a historical real-Syncthing TLS-bridge harness for the old demo identities. It requires its own test keys; it is not an authoritative test of the new physical-phone WLAN/TLS transport. A host test cannot prove a device ABI or WLAN behavior.
