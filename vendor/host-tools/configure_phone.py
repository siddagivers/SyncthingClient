#!/usr/bin/env python3
"""Prepare a unique phone identity and pinned Syncthing peer for Belle direct mode."""
import argparse
import ipaddress
import pathlib
import shutil
import subprocess
import sys
import os
import hashlib

from deviceid import device_id_string


def run(*args):
    return subprocess.check_output(args, stderr=subprocess.PIPE)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--server', required=True, help='LAN IPv4 of the Syncthing machine')
    p.add_argument('--peer-cert', required=True, type=pathlib.Path, help='server cert.pem (NOT https-cert.pem or key.pem)')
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
    cert = args.peer_cert.resolve(strict=True)
    peer_text = run('openssl','x509','-in',str(cert),'-noout','-text').decode()
    if 'Public Key Algorithm: ED25519' in peer_text or 'Public Key Algorithm: ED448' in peer_text:
        p.error('This SDK cannot negotiate Ed25519/Ed448 certificates; use a separate ECDSA/RSA test instance. Do not replace your existing Syncthing identity.')
    if not ('Public Key Algorithm: id-ecPublicKey' in peer_text or 'Public Key Algorithm: rsaEncryption' in peer_text):
        p.error('unsupported peer certificate algorithm')
    out = args.output.resolve()
    out.mkdir(mode=0o700,parents=True,exist_ok=True)
    phone_key,phone_crt = out/'phone.key',out/'phone.crt'
    if phone_key.exists() != phone_crt.exists():
        p.error('incomplete phone identity; restore the missing file, or choose a new output directory')
    if not phone_key.exists():
        # Unique ECDSA P-256 certificate, compatible with Syncthing and the SDK.
        old = os.umask(0o077)
        try:
            run('openssl','req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-nodes','-sha256','-days','3650','-subj','/CN=Syncthing Symbian','-keyout',str(phone_key),'-out',str(phone_crt))
        finally:
            os.umask(old)
    phone_key.chmod(0o600)
    if run('openssl','x509','-in',str(phone_crt),'-pubkey','-noout') != run('openssl','pkey','-in',str(phone_key),'-pubout'):
        p.error('existing phone certificate and key do not match')
    peer_der=run('openssl','x509','-in',str(cert),'-outform','DER')
    local_der=run('openssl','x509','-in',str(phone_crt),'-outform','DER')
    if local_der==peer_der:p.error('peer and phone certificate must be different')
    # Normalize to one CERTIFICATE PEM; never copy the server private key.
    (out/'peer.crt').write_bytes(run('openssl','x509','-in',str(cert),'-outform','PEM'))
    (out/'settings.txt').write_text(f'server={ip}\nport={args.port}\nfolder={args.folder}\niap={args.iap}\n',encoding='utf-8')
    print('Phone device ID:',device_id_string(local_der))
    print('Peer device ID: ',device_id_string(peer_der))
    print('Copy this entire directory to C:\\SyncthingConfig on the Nokia: ',out)
    print('Keep phone.key private. Add the phone device ID and share folder',args.folder,'as Send & Receive in Syncthing.')

if __name__=='__main__':
    try: main()
    except subprocess.CalledProcessError as e:
        sys.exit(e.stderr.decode(errors='replace'))
