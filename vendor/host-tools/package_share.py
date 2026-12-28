#!/usr/bin/env python3
"""Sign a Belle SIS that installs an app-owned marker on mass memory.

The SDK's SIS writer accepts only application resources. Use its inspected,
uncompressed, unsigned four-file package as the input. Preserve the executable,
registration resources and UID. Add the user-grantable camera permission
to both executable and SIS before signing. Only the marker is installer-owned
in the share. All other data belongs to the user.
"""
import argparse
import binascii
import hashlib
from pathlib import Path
import struct
import subprocess
import tempfile
import zlib

from symbian.native import require_native
from symbian.packaging import inspect_package
from symbian.packaging.signing import IdentityStore

TARGET = r"E:\SyncthingShare\.symbian-sync-folder-e6c777be"
MARKER = b"Syncthing Client for Symbian\r\n"
# SISX field numbers from the Symbian SIS format.
STRING, ARRAY, COMPRESSED, CONTENTS, CONTROLLER = 1, 2, 3, 12, 13
CERT_CHAIN, FILE_DESC, HASH, INSTALL, DATA, UNIT, FILE_DATA = 22, 24, 25, 28, 30, 31, 32
CTRL_CRC, DATA_CRC, SIGNATURE, BLOB, ALGORITHM, SIGN_CHAIN, INDEX = range(34, 41)


def check(valid, message):
    if not valid:
        raise ValueError(message)


def u32(value):
    return struct.pack("<I", value)


def field(kind, value):
    return struct.pack("<II", kind, len(value)) + value + bytes(-len(value) % 4)


def string(value):
    return field(STRING, value.encode("utf-16le"))


def array(kind, fields):
    check(all(f[:4] == u32(kind) for f in fields), "Mixed SIS array")
    return field(ARRAY, u32(kind) + b"".join(f[4:] for f in fields))


def unpack(raw, kind):
    number, size = struct.unpack_from("<II", raw)
    check(number == kind and size < (1 << 31) and len(raw) == 8 + size + (-size % 4),
          f"Invalid SIS field {kind}")
    return raw[8:8 + size]


def fields(raw, expected):
    result = []
    for kind in expected:
        n = struct.unpack_from("<I", raw, 4)[0]
        length = 8 + n + (-n % 4)
        item, raw = raw[:length], raw[length:]
        unpack(item, kind)
        result.append(item)
    check(not raw, "Unexpected extra SIS fields")
    return result


def entries(raw, kind):
    body = unpack(raw, ARRAY)
    check(body[:4] == u32(kind), "Unexpected SIS array type")
    body = body[4:]
    result = []
    while body:
        n = struct.unpack_from("<I", body)[0]
        length = 4 + n + (-n % 4)
        item, body = u32(kind) + body[:length], body[length:]
        unpack(item, kind)
        result.append(item)
    return result


def compressed(raw):
    return field(COMPRESSED, struct.pack("<IQ", 0, len(raw)) + raw)


def contents(raw):
    body = unpack(raw, COMPRESSED)
    check(body[:12] == struct.pack("<IQ", 0, len(body)-12), "Expected raw SIS data")
    return body[12:]


def checksum(kind, raw):
    return field(kind, struct.pack("<H", binascii.crc_hqx(raw, 0)))


def parts(package, signed):
    csum, dsum, ctrl, data = fields(unpack(package[16:], CONTENTS),
                                   [CTRL_CRC, DATA_CRC, COMPRESSED, DATA])
    check(csum == checksum(CTRL_CRC, ctrl) and dsum == checksum(DATA_CRC, data),
          "SIS CRC mismatch")
    types = [14, 16, 15, 17, 19, INSTALL] + ([SIGN_CHAIN] if signed else []) + [INDEX]
    control = fields(unpack(contents(ctrl), CONTROLLER), types)
    descriptions, embedded, conditions = fields(unpack(control[5], INSTALL), [ARRAY]*3)
    units = entries(unpack(data, DATA), UNIT)
    check(len(units) == 1, "Expected a single data unit")
    payloads = entries(unpack(units[0], UNIT), FILE_DATA)
    descriptions = entries(descriptions, FILE_DESC)
    check(len(descriptions) == len(payloads), "File count mismatch")
    return control, embedded + conditions, descriptions, payloads


def marker_description(index):
    # SISHash algorithm 1 and SISFileOperation::EOpInstall. No run or delete action.
    digest = field(HASH, u32(1) + field(BLOB, hashlib.sha1(MARKER).digest()))
    attrs = struct.pack("<IIQQI", 1, 0, len(MARKER), len(MARKER), index)
    return field(FILE_DESC, string(TARGET) + string("") + digest + attrs)


def openssl(*args, data=b""):
    return subprocess.run(["openssl", *args], input=data, capture_output=True,
                          timeout=30, check=True).stdout


# SDK 0.3.0 can only emit NetworkServices. Declare the additional
# user-grantable camera permission at packaging time for this app. The SIS
# installer displays the request and enforces the certificate's permissions.
NETWORK = 1 << 13
CAMERA = 1 << 19  # ECapabilityUserEnvironment, e32capability.h
APP_CAPS = NETWORK | CAMERA


def header_crc(exe):
    # E32ImageHeaderV for the SDK's uncompressed ARM application.
    header = bytearray(exe[:156])
    struct.pack_into("<I", header, 20, 0xc90fdaa2)
    return zlib.crc32(header, 0xffffffff) ^ 0xffffffff


def camera_files(description, payload):
    exe = contents(unpack(payload, FILE_DATA))
    check(exe[16:20] == b"EPOC" and exe[8:12] == u32(0xe6c777be) and
          exe[128:132] == exe[8:12] and exe[100:104] == u32(156) and
          exe[136:144] == struct.pack("<Q", NETWORK) and
          exe[20:24] == u32(header_crc(exe)), "Unexpected E32 header")
    app = bytearray(exe)
    struct.pack_into("<Q", app, 136, APP_CAPS)
    struct.pack_into("<I", app, 20, header_crc(app))

    def attrs(flags, binary):
        return field(41, u32(flags)) + field(
            HASH, u32(1) + field(BLOB, hashlib.sha1(binary).digest()))

    old = attrs(NETWORK, exe)
    check(description.count(old) == 1, "Mismatched executable permissions or payload")
    return (description.replace(old, attrs(APP_CAPS, app)),
            field(FILE_DATA, compressed(bytes(app))))


def sign(unsigned, cert, key, with_marker):
    control, rest, descriptions, payloads = parts(unsigned, False)
    if with_marker:
        descriptions[0], payloads[0] = camera_files(descriptions[0], payloads[0])
        descriptions.append(marker_description(len(payloads)))
        payloads.append(field(FILE_DATA, compressed(MARKER)))
    install = field(INSTALL, array(FILE_DESC, descriptions) + rest)
    to_sign = b"".join(control[:5]) + install
    # The Belle SIS RSA signature profile is the same one used by the SDK.
    algorithm = field(ALGORITHM, string("1.2.840.113549.1.1.5"))
    signature = openssl("dgst", "-sha1", "-sign", key, data=to_sign)
    sig = field(SIGNATURE, algorithm + field(BLOB, signature))
    chain = field(CERT_CHAIN, field(BLOB, openssl("x509", "-in", cert, "-outform", "DER")))
    signatures = field(SIGN_CHAIN, array(SIGNATURE, [sig]) + chain)
    ctrl = compressed(field(CONTROLLER, to_sign + signatures + control[-1]))
    data = field(DATA, array(UNIT, [field(UNIT, array(FILE_DATA, payloads))]))
    return unsigned[:16] + field(CONTENTS, checksum(CTRL_CRC, ctrl) +
                                 checksum(DATA_CRC, data) + ctrl + data)


def verify(unsigned, signed, cert):
    original, oldrest, oldmeta, oldfiles = parts(unsigned, False)
    ctrl, rest, meta, files = parts(signed, True)
    check(signed[:16] == unsigned[:16] and ctrl[:5] == original[:5] and
          ctrl[-1] == original[-1] and rest == oldrest, "Changed package metadata")
    oldmeta[0], oldfiles[0] = camera_files(oldmeta[0], oldfiles[0])
    check(meta == oldmeta + [marker_description(len(oldfiles))] and
          files == oldfiles + [field(FILE_DATA, compressed(MARKER))],
          "Unexpected package file changes")
    sigs, chain = fields(unpack(ctrl[-2], SIGN_CHAIN), [ARRAY, CERT_CHAIN])
    check(unpack(unpack(chain, CERT_CHAIN), BLOB) ==
          openssl("x509", "-in", cert, "-outform", "DER"), "Certificate mismatch")
    sig, = entries(sigs, SIGNATURE)
    alg, blob = fields(unpack(sig, SIGNATURE), [ALGORITHM, BLOB])
    check(unpack(alg, ALGORITHM) == string("1.2.840.113549.1.1.5"), "Unexpected signature")
    with tempfile.TemporaryDirectory() as work:
        pub, signature = Path(work)/"public.pem", Path(work)/"signature"
        pub.write_bytes(openssl("x509", "-in", cert, "-pubkey", "-noout"))
        signature.write_bytes(unpack(blob, BLOB))
        openssl("dgst", "-sha1", "-verify", pub, "-signature", signature,
                data=b"".join(ctrl[:-2]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unsigned", type=Path)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--identity", default="dev-local")
    args = parser.parse_args()
    base = args.unsigned.read_bytes()
    info = inspect_package(args.unsigned)
    check(info["uid"] == 0xe6c777be and info["application_registered"] and
          not info["signed_package"] and len(info["files"]) == 4,
          "Expected the SDK-generated Syncthing Client package")
    cert, key = IdentityStore().paths(args.identity)
    reference = require_native().sign_sis(base, cert.read_bytes(), key.read_bytes())
    check(sign(base, cert, key, False) == reference, "SDK signing format differs")
    signed = sign(base, cert, key, True)
    verify(base, signed, cert)
    with args.destination.open("xb") as f:
        f.write(signed)
    print("Signed and verified", args.destination, hashlib.sha256(signed).hexdigest())
    print("Requested permissions: NetworkServices and UserEnvironment (QR camera)")
    print("Installer marker", TARGET)


if __name__ == "__main__":
    main()
