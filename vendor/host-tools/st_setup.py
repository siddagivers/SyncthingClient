#!/usr/bin/env python3
"""Prepares the headless Syncthing test instance.

- Ensures the test identity (st.crt/st.key) is installed as the daemon cert.
- Bootstraps config.xml on first run, then patches in:
    * the phone as a device (id + address tcp://127.0.0.1:22000)
    * a folder "symbiantest" synced with the phone device
    * discovery/relay/NAT/browser disabled (quiet LAN-only test)
- Creates the sync directory and its .stfolder marker.

v2.2 note: device certificates are NOT part of config.xml anymore; Syncthing
uses InsecureSkipVerify and derives the peer's device ID from the certificate
it presents in the TLS handshake. So adding the device by ID is sufficient.

Usage: st_setup.py [--start]
"""
import os
import shutil
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

SYNCTHING = "/tmp/opencode/syncthing-linux-amd64-v2.2.0/syncthing"
TESTDIR = "/tmp/opencode/st-test"
HOME = f"{TESTDIR}/home"
TOY = "/tmp/opencode/toy"
SYNCED = f"{TESTDIR}/synced"
PHONE_ID = "6UPM5TM-S7Q5AWK-3QO22FQ-KADEBBM-CDCDMP7-LRTTUWH-OSKG4Y2-4J7NJAQ"
BRIDGE_ADDR = "tcp://127.0.0.1:22000"
FOLDER_ID = "symbiantest"


def log(msg):
    print(f"[st-setup] {msg}", flush=True)


def ensure_identity():
    os.makedirs(HOME, exist_ok=True)
    shutil.copy(f"{TOY}/st.crt", f"{HOME}/cert.pem")
    shutil.copy(f"{TOY}/st.key", f"{HOME}/key.pem")
    log("test identity installed (st.crt/st.key -> home/cert.pem,key.pem)")


def bootstrap_config():
    config = f"{HOME}/config.xml"
    if os.path.exists(config):
        log("config.xml already present")
        return
    log("bootstrapping default config (brief daemon run)...")
    env = dict(os.environ, STNODEFAULTFOLDER="1")
    proc = subprocess.Popen(
        [SYNCTHING, f"--home={HOME}", "--no-browser"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
    for _ in range(30):
        if os.path.exists(config):
            break
        time.sleep(1)
    else:
        sys.exit("config.xml was not created")
    time.sleep(1)
    proc.terminate()
    proc.wait(timeout=10)
    log("bootstrap done")


def patch_config():
    config = f"{HOME}/config.xml"
    tree = ET.parse(config)
    root = tree.getroot()

    # --- options: keep the test quiet and local ---
    options = root.find("options")
    quiet = {
        "globalAnnounceEnabled": "false",
        "localAnnounceEnabled": "false",
        "relaysEnabled": "false",
        "natEnabled": "false",
        "startBrowser": "false",
        "urAccepted": "-1",  # suppress usage reporting prompts
        "crashReportingEnabled": "false",
        # Don't fight the bridge for the default sync port 22000.
        "listenAddress": "tcp://127.0.0.1:22009",
    }
    for tag, value in quiet.items():
        el = options.find(tag)
        if el is not None:
            el.text = value

    # --- device: the phone ---
    # v2.2 schema: <device> elements are DIRECT children of <configuration>
    # (no <devices> wrapper); same for <folder>.
    existing = {d.get("id") for d in root.findall("device")}
    if PHONE_ID not in existing:
        dev = ET.SubElement(root, "device")
        dev.set("id", PHONE_ID)
        dev.set("name", "SymbianPhone")
        dev.set("compression", "metadata")
        dev.set("introducer", "false")
        dev.set("skipIntroductionRemovals", "false")
        dev.set("introducedBy", "")
        ET.SubElement(dev, "address").text = BRIDGE_ADDR
        ET.SubElement(dev, "paused").text = "false"
        ET.SubElement(dev, "autoAcceptFolders").text = "false"
        log(f"added device {PHONE_ID} -> {BRIDGE_ADDR}")
    else:
        log("phone device already configured")

    # --- folder: shared with the phone ---
    have = {f.get("id") for f in root.findall("folder")}
    if FOLDER_ID not in have:
        fld = ET.SubElement(root, "folder")
        fld.set("id", FOLDER_ID)
        fld.set("label", "SymbianTest")
        fld.set("path", SYNCED)
        fld.set("type", "sendreceive")
        fld.set("rescanIntervalS", "3600")
        fld.set("fsWatcherEnabled", "true")
        fld.set("fsWatcherDelayS", "10")
        fld.set("ignorePerms", "false")
        fld.set("autoNormalize", "true")
        ET.SubElement(fld, "filesystemType").text = "basic"
        d = ET.SubElement(fld, "device")
        d.set("id", PHONE_ID)
        d.set("introducedBy", "")
        fld.set("paused", "false")
        fld.set("markerName", ".stfolder")
        log(f"added folder {FOLDER_ID} ({SYNCED}) shared with phone")
    else:
        log("folder already configured")

    tree.write(config, xml_declaration=False, encoding="unicode")
    # Syncthing expects no XML declaration issues; re-read to verify.
    ET.parse(config)
    log("config.xml patched and re-parsed OK")


def ensure_synced_dir():
    os.makedirs(SYNCED, exist_ok=True)
    marker = f"{SYNCED}/.stfolder"
    if not os.path.exists(marker):
        os.makedirs(marker, exist_ok=True)
    log(f"sync directory ready: {SYNCED} (marker .stfolder)")


def main():
    ensure_identity()
    bootstrap_config()
    patch_config()
    ensure_synced_dir()
    if "--start" in sys.argv:
        log("starting syncthing...")
        env = dict(os.environ, STNODEFAULTFOLDER="1")
        logfile = open(f"{TESTDIR}/syncthing.log", "ab")
        proc = subprocess.Popen(
            [SYNCTHING, f"--home={HOME}", "--no-browser"],
            stdout=logfile, stderr=logfile, env=env,
            start_new_session=True)
        with open(f"{TESTDIR}/syncthing.pid", "w") as f:
            f.write(str(proc.pid))
        log(f"syncthing started, pid {proc.pid}, log {TESTDIR}/syncthing.log")


if __name__ == "__main__":
    main()
