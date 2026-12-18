# syncthing_client

Open this project in CLion: the `Symbian App` CMake profile is enabled.
SDK location is the local `sdk-location.json` setting.
Both the IDE profile and `symbian-pic` CLI preset select the actual
cross compiler;
no separately named “Symbian ARM” toolchain is required.

```sh
symbian app build --project .
symbian app run --project .
symbian emu resolve --project .
```

ROM / drive Z lives in the user's shared firmware store. Settings inherit
global -> SDK -> project -> command overrides. Import a dump with
`symbian firmware import DUMP.7z --name device --use global`, or select one
for this project with `symbian emu configure --scope project --project .
--firmware device`. Project selections use exact portable content IDs.
`emulator.json` is optional; firmware is not included in this project or SDK.
Use `sdk-run --firmware device` for one run, or put the same override in the
IDE's program arguments. Debug accepts the same flags through `sdk-debug`.
The current starter needs EKA2 ARM EABI imports and Window Server/font services;
importing an EKA1 dump does not supply that missing application ABI.

Choose **App Run** in CLion. It executes the installed SDK supervisor,
which publishes a matching ELF/E32 pair and owns a fresh emulator instance.
Choose **App Debug** to launch the emulator halted and attach ARM GDB;
set a breakpoint in `LogTime`, continue, and tap the screen.
GDB uses the app's actual runtime mapping. Stop reaps the emulator.
The generated debug configuration requires the declared ARM GDB executable.

The app displays hello world and appends local system time for each tap or
Enter/centre key. It adds a second row after a 1.5-second timer Future;
Clear cancels those Tasks before they can update the view. Its TimerPump and
EventMailbox share one Window Server event-thread wait. The modern C++ runtime,
Abseil Status and timer tasks are required and enabled unconditionally.
The selected firmware must provide libpthread.dll. The app adapts to compact
screens and uses the default font.
It retains the latest twelve lines. Clear removes them; Exit or Escape
cancels and drains outstanding requests and closes
handles. Left/right softkeys provide Clear/Exit; Backspace clears.
On the smallest screens only the newest fitting rows are visible.
Focus loss disables input; focus gain redraws.

Edit `app.cc` for drawing, input and timer behavior. State lives in the
window event loop that uses it; `LogTime` formats the local time and returns
an Abseil Status. ASCII is converted to UTF-16 at the W32 API.
No Qt dependency is needed by this native W32 app.

The runtime disables C++ exceptions and RTTI. Ordinary allocation failure
exits with KErrNoMemory; STL allocation is not a recoverable StatusOr API.
The selected SDK supplies the target headers, frozen ordinal proxies,
runtime libraries and compiler. Firmware, the emulator and guest GDB are
configured separately; firmware is copied into a disposable instance for
each run.

Target ISA: **armv6**, 32-bit ARM EABI soft-float.
New projects use armv6 by default. Use `symbian init --architecture armv5t`
to select the older ISA.
ISA selection does not identify the physical processor from a ROM dump. Keep
separate CMake build trees for different targets; the SDK chooses the matching
runtime archive. Target selection lives once in `symbian-project.json`'s
`preferences.architecture`; CMake, the CLI and the IDE use that same value.
Change it and reconfigure in a separate build tree. Reconfiguration checks
compiler/target identity.

Application UID 0xe6c777be is an experimental development identity.
The example is fixed-orientation and has no persistent storage. It has
not been validated on a physical phone. Its package registers an application
menu entry. Edit `[application]` in `symbian.toml` for the fallback caption,
short caption and project-relative SVG icon. Add a
`[application.localizations.fr]` table with `caption` and `short_caption`
to translate the menu entry. The SDK compiles these assets; application code
needs no RSS files. In-app text remains separate from menu translations.

## Syncthing interop status (verified 2026-12-12)

### Host verification (authoritative)
`./vendor/host-tools/run_host_test.sh` recreates the whole environment and
runs 13 checks against a real Syncthing v2.2.0 daemon: SHA-256/device-ID/
protobuf/LZ4/framing unit tests, local-discovery beacon received and
registered by Syncthing (DeviceDiscovered fires), TLS 1.3 + ALPN bep/1.0
session, hello/ClusterConfig/index exchange, block request served, file
synced byte-identical, folder completion 100%. Currently: 13/13 PASS.

### On-device (EKA2L1 0.1.0, RM-596 N8 Belle)
The app boots, shows its device ID, binds TCP :22000, runs the discovery
beacon (desktop Syncthing receives the 30 s broadcasts from the guest egress
IP), and completes a real TLS 1.3 BEP session with desktop Syncthing:
hello, ClusterConfig, two-way index, 16 KiB block pipelining; small files
sync byte-identical to the desktop. Signed package:
`.symbian/package/syncthing_client_signed.sis`.

### Known emulator-only gaps (real hardware unaffected)
1. EKA2L1 never completes the esock "send to" RPC (opcode 0x29 missing in
   master): the UDP beacon runs on its own worker thread so a parked RPC
   cannot freeze the app.
2. Inbound TCP delivery is flaky (forwarder hands connections to the guest
   only while an accept RPC is pending): the listener uses a 60 s accept
   deadline to stay pending.
3. The esock bridge answers sustained guest send bursts with KErrGeneral;
   TLS writes are chunked 4 KiB / 30 ms to stay under the ceiling (the SDK
   also caps one Write at 32 KiB).
4. The guest File Server caches directory listings: files created on the
   host side of C:\SyncthingShare after the first access may not appear in
   the advertised index until a fresh boot.
5. Syncthing logs `Peer did not negotiate bep/1.0` because the SDK TLS ALPN
   whitelist only carries HTTP identifiers; Syncthing proceeds anyway.

### SDK gaps worked around in this project
- The package requests the `NetworkServices` process capability (E32 mask
  8192), required by Symbian's TCP/UDP protocol layer.
- The discovery beacon uses native esock `RSocket::SendTo`, matching the
  SDK's `BroadcastProbe`. Open C is unsuitable for this operation because
  its Symbian `SO_BROADCAST` constant is `-1` ("not supported") and its
  libc bridge rejected the broadcast with EACCES on physical hardware.
- `symbian_entropy.cc` overrides the fail-closed `mbedtls_hardware_poll`
  stub in the prebuilt libmbedcrypto.a (otherwise psa_crypto_init fails and
  every TLS setup dies with "PSA crypto initialization failed").
- Block size default reduced to 16 KiB (Syncthing-native) for pipelined
  flow control; see proto/session.h.
