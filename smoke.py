"""Verifikasi HTTP pascadeployment, bukan benchmark atau pengganti unit test."""
import argparse
import json
import time
from urllib.error import HTTPError, URLError
from urllib.request import urlopen


def get(base, path):
    try:
        with urlopen(base.rstrip("/") + path, timeout=3) as response:
            return response.status, json.load(response)
    except HTTPError as error:
        return error.code, json.load(error)


def check(base, version, environment):
    status, body = get(base, "/health")
    if status != 200 or body.get("status") != "up":
        raise ValueError("health gagal")
    status, body = get(base, "/version")
    if status != 200 or body != {"version": version, "environment": environment}:
        raise ValueError("identitas versi/environment tidak cocok")
    for amount, expected in [(49_999, 0), (50_000, 500), (275_550, 2755), (900_000, 5000)]:
        status, body = get(base, "/biaya?amount=" + str(amount))
        if status != 200 or body != {"amount": amount, "biaya": expected}:
            raise ValueError("transaksi gagal: amount=" + str(amount))
    status, _ = get(base, "/biaya?amount=-1")
    if status != 400:
        raise ValueError("input tidak valid belum ditolak")
    return {"status": "PASS", "version": version, "environment": environment,
            "checks": 7, "scope": "health, identity, 4 valid transactions, 1 invalid input"}


def wait_and_check(base, version, environment, timeout=30):
    deadline = time.monotonic() + timeout
    last_error = "belum dicoba"
    while True:
        try:
            return check(base, version, environment)
        except (ValueError, URLError, OSError, json.JSONDecodeError) as error:
            last_error = str(error)
            if time.monotonic() >= deadline:
                raise RuntimeError(last_error) from error
            time.sleep(1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("base_url")
    parser.add_argument("--version", required=True)
    parser.add_argument("--environment", required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(wait_and_check(args.base_url, args.version, args.environment), indent=2))
    except RuntimeError as error:
        print("FAIL:", error)
        raise SystemExit(1)
