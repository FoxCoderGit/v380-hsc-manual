import argparse
import getpass
import json
import math
from pathlib import Path

from . import v380_hsc as hsc


def select_camera(username, password, device_id):
    login = hsc.account_login(username, password)
    token = (login.get("data") or {}).get("access_token")
    if not token:
        raise hsc.V380Error("Account login returned no access token")
    device = hsc._find_device(hsc.fetch_device_list(token), device_id)
    if device is None:
        raise hsc.V380Error("The camera is absent from the authorized account list")
    public_key = device.get("public_key") or device.get("pKey") or device.get("p_key")
    if not public_key:
        raise hsc.V380Error("Camera public key is absent from the account list")
    return token, public_key


def main():
    parser = argparse.ArgumentParser(description="Capture original HSC video from your account")
    parser.add_argument("--device-id", type=int, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--duration", type=float, default=15.0)
    args = parser.parse_args()
    if not 0 < args.device_id <= 0xFFFFFFFF:
        parser.error("Device ID must be a positive uint32")
    if not math.isfinite(args.duration) or not 0 < args.duration <= 120:
        parser.error("Duration must be between 0 and 120 seconds")
    if args.output.exists():
        parser.error("Choose a new output file")
    username = input("V380 account: ")
    password = getpass.getpass("Password: ")
    try:
        token, key = select_camera(username, password, args.device_id)
        result = hsc.record_live(args.device_id, token, key, args.output, args.duration)
        if not result["bytes_written"]:
            raise hsc.V380Error("Capture ended without video payload")
    except (hsc.V380Error, OSError) as exc:
        parser.exit(1, f"{exc}\n")
    print(json.dumps({name: result[name] for name in ("video_frames", "bytes_written")}))


if __name__ == "__main__":
    main()
