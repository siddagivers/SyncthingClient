#!/usr/bin/env python3
"""Prepare a unique phone identity and pinned Syncthing peer for Belle direct mode."""
import argparse
import ipaddress
import pathlib
import shutil
import subprocess
import sys
import os
import base64
import re

from deviceid import device_id_string, chunkify, luhnify


def openssl_path():
    explicit = os.environ.get('OPENSSL_EXE')
    if explicit:
        path = pathlib.Path(explicit.strip('"'))
        if not path.is_absolute() or not path.is_file():
            sys.exit('Set OPENSSL_EXE to the full path of openssl.exe.')
        return str(path)
    if os.name == 'nt':
        # Try installed copies even if the terminal predates the PATH change.
        for root in ('ProgramW6432', 'ProgramFiles', 'ProgramFiles(x86)'):
            if not os.environ.get(root):
                continue
            for subdir in ('OpenSSL-Win64/bin', 'OpenSSL-Win32/bin',
                           'OpenSSL/bin', 'Git/usr/bin', 'Git/mingw64/bin'):
                path = pathlib.Path(os.environ[root], subdir, 'openssl.exe')
                if path.is_file():
                    return str(path)
    return shutil.which('openssl')


def openssl(*args):
    exe = openssl_path()
    if not exe:
        sys.exit('OpenSSL command not found. Install the OpenSSL command-line tools '
                 'or set OPENSSL_EXE to the full path of openssl.exe.')
    return subprocess.check_output([exe, *args], stderr=subprocess.PIPE)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--server', required=True, help='LAN IPv4 of the Syncthing machine')
    pin = p.add_mutually_exclusive_group(required=True)
    pin.add_argument('--peer-id', help='full Device ID from Syncthing Actions > Show ID (app 0.5.1+)')
    pin.add_argument('--peer-cert', type=pathlib.Path, help='server cert.pem (NOT https-cert.pem or key.pem)')
    p.add_argument('--folder', default='symbiantest', help='Syncthing folder ID, not path or label')
    p.add_argument('--port', type=int, default=22000)
    p.add_argument('--iap', type=int, default=0, help='0=choose WLAN; otherwise Symbian IAP ID')
    p.add_argument('--output', type=pathlib.Path, default=pathlib.Path('SyncthingConfig'))
    args = p.parse_args()
    ip = ipaddress.IPv4Address(args.server)
    if ip.is_loopback or ip.is_unspecified or ip.is_multicast or not 1 <= args.port <= 65535 or not 0 <= args.iap <= 0xffffffff:
        p.error('invalid server, port or IAP')
    if not args.folder or len(args.folder.encode())>128 or any(c in args.folder for c in '\r\n\t'):
        p.error('invalid folder ID')
    if args.peer_id is not None:
        peer_id = args.peer_id.strip().upper()
        if not re.fullmatch(r'[A-Z2-7]{7}(?:-[A-Z2-7]{7}){7}', peer_id):
            p.error('copy the complete hyphenated PC Device ID')
        compact = peer_id.replace('-', '')
        raw = ''.join(compact[i:i+13] for i in range(0,56,14))
        decoded = base64.b32decode(raw+'====')
        if chunkify(luhnify(base64.b32encode(decoded).decode().rstrip('='))) != peer_id:
            p.error('PC Device ID checksum or padding is invalid')
    else:
        cert = args.peer_cert.resolve(strict=True)
        peer_text = openssl('x509','-in',str(cert),'-noout','-text').decode()
        if 'Public Key Algorithm: ED25519' in peer_text or 'Public Key Algorithm: ED448' in peer_text:
            p.error('This SDK cannot negotiate Ed25519/Ed448 certificates; use a separate ECDSA/RSA test instance. Do not replace your existing Syncthing identity.')
        if not ('Public Key Algorithm: id-ecPublicKey' in peer_text or 'Public Key Algorithm: rsaEncryption' in peer_text):
            p.error('unsupported peer certificate algorithm')
        peer_der=openssl('x509','-in',str(cert),'-outform','DER')
        peer_id=device_id_string(peer_der)
    out = args.output.resolve()
    out.mkdir(mode=0o700,parents=True,exist_ok=True)
    phone_key,phone_crt = out/'phone.key',out/'phone.crt'
    if phone_key.exists() != phone_crt.exists():
        p.error('incomplete phone identity; restore the missing file, or choose a new output directory')
    if not phone_key.exists():
        # Unique ECDSA P-256 certificate, compatible with Syncthing and the SDK.
        old = os.umask(0o077)
        try:
            openssl('req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-nodes','-sha256','-days','3650','-subj','/O=Syncthing/OU=Nokia N8/CN=syncthing','-addext','subjectAltName=DNS:syncthing','-keyout',str(phone_key),'-out',str(phone_crt))
        finally:
            os.umask(old)
    phone_key.chmod(0o600)
    if openssl('x509','-in',str(phone_crt),'-pubkey','-noout') != openssl('pkey','-in',str(phone_key),'-pubout'):
        p.error('existing phone certificate and key do not match')
    local_der=openssl('x509','-in',str(phone_crt),'-outform','DER')
    if device_id_string(local_der)==peer_id:p.error('peer and phone certificate must be different')
    settings=f'server={ip}\nport={args.port}\nfolder={args.folder}\niap={args.iap}\n'
    if args.peer_id is not None:
        settings+=f'peer_id={peer_id}\n'
    else:
        # Write only the same public certificate that was inspected.
        import ssl
        (out/'peer.crt').write_text(ssl.DER_cert_to_PEM_cert(peer_der),encoding='ascii')
    (out/'settings.txt').write_text(settings,encoding='utf-8')
    print('Phone device ID:',device_id_string(local_der))
    print('Peer device ID: ',peer_id)
    files = 'settings.txt, phone.crt, phone.key' + (', peer.crt' if args.peer_cert else '')
    print('Copy', files, 'from', out, 'to C:\\Data\\SyncthingConfig on the Nokia')
    print('Keep phone.key private. Add the phone device ID and share folder',args.folder,'as Send & Receive in Syncthing.')

if __name__=='__main__':
    try: main()
    except subprocess.CalledProcessError as e:
        sys.exit(e.stderr.decode(errors='replace'))
    except OSError as e:
        sys.exit(f'Could not prepare phone configuration: {e}')
