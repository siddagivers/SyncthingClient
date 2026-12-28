# Syncthing Client for Symbian Belle / Anna (ARMv6)

**0.5.7 N8 test build.** This native Symbian C++ client
connects to a Syncthing peer over WLAN using TCP, TLS and BEP.

## Pair directly on the phone

A fresh installation can complete setup without Python, OpenSSL, a PC setup
script or a USB configuration transfer. Both devices still have to approve
the relationship and share the same folder. A PC is optional when another
supported Syncthing device on the LAN accepts incoming TCP connections.

1. Install **Syncthing.sis** with E: writable. The installer requests
   network access and **UserEnvironment** for the QR camera. Set the phone
   clock correctly and connect both devices to the same trusted WLAN.
2. Open the N8 app. On a fresh setup it creates an ECDSA P-256 key and
   self-signed certificate using the SDK's secure random provider. The
   Device ID appears as text and a QR code. Only the public Device ID is
   in the QR code. Closing during setup and returning reuses the saved ID.
3. On the other device choose **Add Remote Device**. Scan the phone's QR
   if supported, or enter its eight groups of text. Share a small **Send
   & Receive** folder with the N8 and note its exact folder ID.
4. On the N8 tap **Pair device → Scan QR**. Point the camera at the
   other device's Syncthing **Actions → Show ID** code. You can also type
   its ID, with hyphens added automatically. The app closes the camera
   when you leave the scan screen. Camera frames remain in memory only.
5. Check all eight groups against the other device. Tap **Next** and enter
   its LAN IPv4 address. Leave port **22000** unless you changed the TCP
   sync port. The QR does not include these settings. Tap **Next** and
   enter the exact folder ID, which can differ from its label and path.
6. Review the ID and local path. Existing local files may be sent to that
   device. Tap **Save & exit** and reopen the app to sync. Tap your ID
   and choose **Edit setup** to change an on-phone pairing. Saving a
   different peer replaces that one connection. It keeps the phone's ID.

The app stores generated identities and pairing details under
`C:\private\e6c777be\`. Uninstalling may remove the identity, so update
in place. Existing file-based configurations take priority and stay
unchanged. If an old key or certificate is present without its settings,
restore the missing file before starting. Never share private keys.

## Upgrading from 0.5.6

Exit the client. Make sure the N8 can write to `E:` (disconnect USB mass
storage mode), then open the signed SIS in File Manager. The 0.5.7 release
uses the same app UID and signing certificate as the 0.5.6 Belle release.
Keep your configuration and pairing. Tap the Device ID on the main screen
to show its QR code. On an existing file-based setup, **Check peer** scans
the other device's code and reports whether it matches. This never changes
the stored peer. **Settings** still controls the local folder.

The 0.5.5 client could disconnect immediately after `Peer ClusterConfig
confirmed` with native error `-12` when the sync folder was missing.
Version 0.5.6 creates the folder before opening `.symbian-sync-state`.
The SIS installs a small marker at
`E:\SyncthingShare\.symbian-sync-folder-e6c777be` to create the default
directory. The app skips this marker during sync. The installer owns only
the marker in the share.

### Choosing the local folder

Fresh installs use `E:\SyncthingShare\`. An upgrade with an existing
`C:\SyncthingShare\.symbian-sync-state` keeps using that folder unless
you choose another. Tap **Settings** at the bottom of the screen, choose
**C:**, **E:** or **F:**, and edit the folder name. Tap **Next**, check
the full path, then tap **Save & exit**. Reopen the app to sync there.
Saving creates the directory and writes `share-path.txt` beside
`settings.txt`. Files and sync history stay in the old folder. Use a
dedicated test directory since files already in the new folder can sync
to the PC.

### Connecting other devices

The N8 connects to one configured device and syncs one folder. **Settings**
changes the local path. To share with more devices through the PC, pair them
with the PC using **Add Remote Device** if needed, then select the folder
on the PC, open **Edit → Sharing**, select the other devices and save.
Accept the share on each device. The PC must run Syncthing to exchange
changes with the phone. Keep a single `peer_id` in the phone configuration.

### Configuration files

The app looks for `C:\Data\SyncthingConfig\settings.txt` first. If that file
or its directory is missing, it tries `C:\SyncthingConfig\settings.txt`.
The selected directory supplies all certificates and the private key.
A missing key or invalid configuration will stop startup. The log shows
the selected directory when configuration succeeds.

Version 0.4.8 on `main` was an inbound, send-only test client. Do not pair
the old shared demo identity. The phone target now excludes the demo
listener, UDP worker and embedded test credentials.

The client uses TLS 1.3 with explicit certificate pinning. An idle timer can
wake the protocol loop without treating inactivity as a TLS failure. A stalled
block request times out even if the PC keeps sending pings. A replacement
index entry cancels any in-flight copy of that path. Changing sharing or
pausing the folder causes a new handshake before more data is exchanged.

## Optional legacy setup using a PC

1. Ensure E: is writable and install the signed development SIS. If Symbian rejects upgrading because the signer differs from the old test package, exit and uninstall only the old application; back up shared data first. Do not remove `C:\SyncthingShare` or an existing phone identity.
2. On the PC, open Syncthing → Actions → Show ID and copy the full Device ID. Identify the LAN IPv4 address and TCP sync port. The web interface uses a separate port. This SDK supports ECDSA/RSA certificates. Ed25519 certificates still require a different TLS implementation.
3. Run this from the repository with Python 3 and OpenSSL. Substitute your PC address, full ID (eight groups of seven) and shared folder ID.

   ```sh
   python3 vendor/host-tools/configure_phone.py \
     --server 192.168.1.100 \
     --peer-id 'PASTE-FULL-PC-DEVICE-ID-HERE' \
     --folder symbiantest \
     --output ./SyncthingConfig
   ```

   On Windows the setup script checks common OpenSSL and Git installation directories and the PATH. Set `OPENSSL_EXE` to the full executable path to select a specific copy.

   Each new configuration gets a unique ECDSA P-256 phone identity. Reuse the same output directory to keep the phone identity across upgrades. Keep `phone.key` private and backed up. Exclude the whole directory from version control and synchronization.
4. Copy `settings.txt`, `phone.crt` and `phone.key` into `C:\Data\SyncthingConfig\` on the Nokia. The app verifies the SHA-256 digest of the actual server certificate against `peer_id`. An invalid or duplicate ID stops setup. When `peer_id` is set, any old `peer.crt` is ignored. For legacy configurations without `peer_id`, use `--peer-cert /path/to/cert.pem` in place of `--peer-id ...` and also copy the generated `peer.crt`. Never copy the PC's private key or use the GUI certificate.

   ```ini
   server=192.168.1.100
   port=22000
   folder=symbiantest
   iap=0
   peer_id=PASTE-FULL-PC-DEVICE-ID-HERE
   ```

   `iap=0` asks the phone to choose a WLAN access point. If a valid numeric WLAN IAP ID is known, set it here for unattended reconnects. An IAP is not the Wi-Fi password, SSID or IP address. Start with a manually connected WLAN and an unlocked screen.
5. Add the printed **Phone device ID** to Syncthing as a remote device. It is the phone that dials the server, so no TCP listener or discovery on the phone is needed. Share a small, otherwise empty **Send & Receive** folder with the same folder ID. Allow the server's TCP sync port (normally 22000) on the trusted LAN firewall. Do not open the management GUI port or disable the firewall.
6. Launch the Nokia application, select WLAN, and watch the log. It should show `TLS: crypto ready`, `WLAN: connection active`, `TCP connected; local IP ...`, `TLS verified: ... bep/1.0`, `Peer ClusterConfig confirmed`, `Sent index`. The header changes to `Connected - index sent` only at this stage. This confirms negotiation, not completion of every file. Try copying one small text file to `E:\SyncthingShare\` and a different small text file into the desktop folder. Keep the phone's clock correct for certificate validation.

### Diagnosing a stalled connection on the N8

The 0.5.4 client could stall at `TLS: init crypto`. Version 0.5.5 removes the
application's `random.dll` override. It checks the Symbian SDK's secure
random provider and initializes PSA once on the network worker before WLAN
selection. TLS and private key parsing use the same PSA random generator
across connections. Certificate pinning and TLS 1.3 remain mandatory.

1. Launch the app and watch for `TLS: check phone RNG`, `TLS: phone RNG OK`,
   `TLS: init PSA` and `TLS: crypto ready`. A fast startup may scroll these
   lines off the screen. A WLAN prompt means these checks already passed.
   If a check fails, the client displays the error code and stays offline.
   Some ROMs may lack a secure random provider recognized by this SDK.
2. Keep the phone awake. After 15 seconds without progress during crypto
   startup, the header shows `Crypto stalled`. Record the last line and
   elapsed time. The indicator cannot interrupt a blocked native call.
   After WLAN connects, the phone loads its certificate and key. The
   40-second network timeout begins at `TLS: start handshake`.
3. `TLS: first send OK` means the phone submitted TLS data to the socket.
   `TLS: PC replied` means the phone received data. Peer authentication still
   has to complete. Look for `TLS verified` and then `Peer ClusterConfig confirmed`.
4. Check Syncthing's **Actions > Logs** on the PC at the same time. If the
   log reports that the peer does not support the certificate's signature
   algorithms, check the device certificate. This SDK supports ECDSA and RSA
   peer certificates. Fresh Syncthing 2.2.0 installations can use Ed25519,
   which this client cannot negotiate. Keep the existing PC identity intact.

In Windows Command Prompt, the following read-only check covers standard
OpenSSL-Win64 and Syncthing installations. For custom paths, use the device
certificate named `cert.pem` from the active Syncthing configuration directory.

```bat
"%ProgramFiles%\OpenSSL-Win64\bin\openssl.exe" x509 -in "%LOCALAPPDATA%\Syncthing\cert.pem" -noout -text | findstr /C:"Public Key Algorithm"
```

### Other diagnostics

- WLAN Start error: access point selection, association, password, WLAN availability. The native `RConnection` owns an explicit WLAN connection and is kept open between TCP retries; it is not dependent on Open C/UDP discovery.
- TCP connect error before TLS: server IP/port, WLAN routing/AP isolation, firewall or listener. A bind error `-14` for the *old inbound listener* is irrelevant in direct mode.
- TLS error: wrong PC Device ID or legacy `peer.crt`, wrong/mismatched phone cert/key, unsupported certificate algorithm, incorrect device time, missing secure native RNG or rejected remote device. Check the server logs and compare Device IDs.
- BEP folder error: confirm exact folder ID and both device IDs in sharing configuration. The client sends a primary ClusterConfig and now waits for the matching peer primary ClusterConfig before its index.
- Screen off: connection ownership and reconnect run on a worker; this build does **not** disable Symbian WLAN power-saving globally or guarantee connectivity during suspend. Test awake first, then screen off and wake. For repeatable diagnosis note which last log line and error number appear.

## Sync status and limitations

- This implementation supports file upload and download, SHA-256 checks per received block, temporary-file staging, cached version metadata, periodic rescan, and non-conflicting file updates. An existing locally altered file is not intentionally overwritten; concurrent versions are logged for manual resolution. No explicit deletion/tombstone propagation, no symlink support, and no automatic conflict resolution. Use a disposable test folder, not a production folder. The Symbian FAT filesystem is case-insensitive; files >2 GiB and very large index/block messages are unsupported. Hidden files/dirs are skipped.
- The client uses pinned device certificates and mutual TLS (TLS 1.3, ALPN `bep/1.0`) in **outbound** direct mode. It will not accept an invalid/missing configuration and silently fall back to the shared embedded test identity. The embedded test fixture is used only by the historical host harness.
- Legacy certificates and keys remain in their original user-readable directory. Protect these files and backups.
- Version 0.5.6 was reported working on a physical N8. Confirm the new 0.5.7 installation, key generation, camera and transfer on a real phone before relying on them.

## On-phone acceptance test

Use an isolated, backed-up test folder. Keep the phone on WLAN and the
app open. Test one change at a time and allow for a 60-second phone scan.

1. Copy a new text file from each side using different names. Compare the
   actual contents. Look for `Received and verified` and `Served request`.
2. Copy a photo larger than 128 KiB from the PC, then another from the phone.
   Compare SHA-256 on a PC against copies retrieved over USB. Try an empty
   directory and an empty file.
3. Edit a received file on the phone and verify the PC changes. Then edit it
   on the PC and verify the phone changes. Restart the app and check that
   there is no repeat download.
4. Disconnect WLAN during a larger transfer. The prior destination must
   remain intact. Restore WLAN and check for a new handshake and verified
   copy. Transfers restart from the beginning. Repeat with the screen locked.
5. If sync fails, record the version, last complete log line and error
   number, plus the time of the PC log entry. Never share private keys.

A deletion on either side is not propagated. An existing copy may return
after reconnect. Concurrent edits need manual reconciliation. The status
line is not a completion indicator. Sync stops when the app exits.

## Build and verification

On the original Linux development host with Python 3.11+, gcc, g++, the
`symbian` CLI and the existing signing identity, run from this checkout:

```sh
python3 vendor/host-tools/build_belle.py --sdk /ai/docker-migration/runtime/apps/opencode/build-tools/symbian/sdk
```

The helper checks the SDK, runs six native host suites, builds the ARMv6
executable, packages it and signs the result in
`.symbian/package/SyncthingClient_v0.5.7_Belle_signed.sis`. If you already
selected another SDK in `sdk-location.json`, omit `--sdk`. It never generates
or replaces phone keys. The equivalent manual steps follow.

For a release build, set `CMAKE_BUILD_TYPE` to `Release` in
`CMakePresets.json` before building. The checkout defaults to `Debug`.


SDK 0.3.0 with EKA2 ARM EABI streams, storage, timer and Mbed TLS libraries. Set `sdk-location.json` to your installed SDK. On the original development machine:

```sh
symbian app build --project .
symbian package --project . --artifact .symbian/build/syncthing_client.exe
python3 vendor/host-tools/package_share.py .symbian/package/syncthing_client.sis .symbian/package/SyncthingClient_v0.5.7_Belle_signed.sis --identity dev-local
```

Use Python with the SDK's `symbian` module installed and OpenSSL on PATH.
SDK 0.3.0 restricts its package inspector to application resources. The
packaging helper checks the four-file unsigned package, compares its
signing output against the SDK before adding the marker, and verifies the
five-file SIS checksums, payloads, certificate and signature. SDK 0.3.0
only emits NetworkServices. The helper also declares the standard
user-grantable camera permission in both application and SIS metadata
before signing. Use the resulting signed package for camera tests. During
the CMake build, `trim_debug_names.py` clears oversized, non-exported
libc++ debug names for the SDK's 512-byte exception descriptor reader.

[Third-party QR library sources and licenses](vendor/qr-sources.md)

The `dev-local` signing identity is machine-specific. For fresh development signing, create one with `symbian signing create --identity dev-local --common-name 'Syncthing development'`.

Run the host storage and settings, crypto startup, configuration, codec,
session and pairing tests with the SDK installed. To include a seventh
test for identity generation, set `MBEDTLS_BUILD` to a host build of the
SDK's Mbed TLS port with `SYMBIAN_MBEDTLS_HOST` and TLS 1.3 enabled.

```sh
SDK=/ai/docker-migration/runtime/apps/opencode/build-tools/symbian/sdk
bash vendor/host-tools/run_regression_tests.sh "$SDK"
```

The older `vendor/host-tools/run_host_test.sh` is a historical real-Syncthing TLS-bridge harness for the old demo identities. It requires its own test keys; it is not an authoritative test of the new physical-phone WLAN/TLS transport. A host test cannot prove a device ABI or WLAN behavior.
