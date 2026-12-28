#!/usr/bin/env python3
"""Build a signed development SIS with the native SDK used for Belle."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[2]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sdk", type=Path, help="SDK root for a fresh checkout")
    parser.add_argument("--identity", default="dev-local", help="existing SDK signing identity")
    args = parser.parse_args()
    settings = ROOT / "sdk-location.json"
    if settings.exists():
        sdk = (ROOT / json.loads(settings.read_text())["sdk"]).resolve()
        if args.sdk and args.sdk.resolve() != sdk:
            parser.error("SDK differs from sdk-location.json. Select the intended SDK first.")
    elif args.sdk:
        sdk = args.sdk.resolve()
    else:
        parser.error("Provide --sdk /path/to/sdk or configure sdk-location.json")
    for path in ("cmake/symbian-arm.cmake", "host/lib/libsymbian_host.a"):
        if not (sdk / path).is_file():
            parser.error(f"Missing SDK component: {sdk / path}")
    cli = shutil.which("symbian") or str(sdk / "bin/symbian")
    if not Path(cli).is_file():
        parser.error("The symbian CLI must be installed or present in SDK/bin")
    if not settings.exists():
        with settings.open("x") as f:
            json.dump({"sdk": str(sdk)}, f)
    version = tomllib.loads((ROOT / "symbian.toml").read_text())["package"]["version"]
    package = ROOT / ".symbian/package"
    output = package / ("SyncthingClient_v" + ".".join(map(str, version)) + "_Belle_signed.sis")
    if output.exists():
        parser.error(f"Keep the existing package safe. Move it before rebuilding: {output}")
    subprocess.run(["bash", "vendor/host-tools/run_regression_tests.sh", str(sdk)],
                   cwd=ROOT, check=True)
    subprocess.run([cli, "app", "build", "--project", "."], cwd=ROOT, check=True)
    subprocess.run([cli, "package", "--project", ".", "--artifact",
                    ".symbian/build/syncthing_client.exe"], cwd=ROOT, check=True)
    subprocess.run([sys.executable, "vendor/host-tools/package_share.py",
                    str(package / "syncthing_client.sis"), str(output),
                    "--identity", args.identity],
                   cwd=ROOT, check=True)
    if not output.is_file() or not output.stat().st_size:
        sys.exit("No signed package was produced")
    print(output)


if __name__ == "__main__":
    main()
