"""SDI 11: runtime secret, hardening, SBOM, vulnerability report, dan policy kelas."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tarfile
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from policy import evaluate
from smoke import wait_and_check

ROOT = Path(__file__).resolve().parent
STATE = ROOT / ".runtime"
EVIDENCE = ROOT / "evidence"
KEY = ROOT / ".secrets" / "demo_api_key.txt"
TAG = "sdi-m11:1.1.0"
VERSION = "1.1.0"
SCANNER = "aquasec/trivy:0.76.2"
BASE = "http://127.0.0.1:8083"


def now():
    return datetime.now(timezone.utc).isoformat()


def save(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2) + "\n")


def load(path):
    return json.loads(path.read_text())


def sha(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def config_digest(archive):
    """Digest config image di dalam arsip `docker image save`.

    Dengan containerd image store, `docker image inspect .Id` berisi digest OCI index,
    sedangkan Trivy melaporkan digest config. Keduanya objek berbeda dari image yang sama,
    jadi dicatat terpisah dan tidak disamakan.
    """
    with tarfile.open(archive) as tar:
        manifest = json.load(tar.extractfile("manifest.json"))
        if len(manifest) != 1:
            raise ValueError("arsip harus berisi tepat satu image")
        member = manifest[0]["Config"]
        blob = tar.extractfile(member).read()
    digest = "sha256:" + hashlib.sha256(blob).hexdigest()
    if not digest.endswith(Path(member).name.removesuffix(".json")):
        raise ValueError("isi config image tidak cocok dengan namanya di arsip")
    return digest


def report_image_id(image):
    # Metadata tanpa config_digest berasal dari image store klasik: image ID = digest config.
    return image.get("config_digest", image["image_id"])


def run(args, capture=False):
    print("+", " ".join(map(str, args)), flush=True)
    result = subprocess.run(args, cwd=ROOT, check=True, text=True,
                            stdout=subprocess.PIPE if capture else None,
                            env={k: v for k, v in os.environ.items() if k != "SDI11_IMAGE"})
    return result.stdout


def compose():
    # Image ID, bukan tag yang dapat berpindah.
    image = load(STATE / "image.json")["image_id"]
    (STATE / "run.env").write_text("SDI11_IMAGE=" + image + "\n")
    return ["docker", "compose", "--env-file", str(STATE / "run.env"), "-p", "sdi11",
            "-f", "compose.security.yaml"]


def new_key():
    KEY.parent.mkdir(parents=True, exist_ok=True)
    KEY.parent.chmod(0o700)
    if KEY.exists():
        KEY.chmod(0o600)
    KEY.write_text(secrets.token_urlsafe(32) + "\n")
    # Compose lokal memakai file bind mount. Non-root container perlu membaca file.
    # Direktori induk host dibatasi 0700; nilai tidak dimasukkan ke image.
    KEY.chmod(0o444)


def prepare():
    STATE.mkdir(exist_ok=True)
    EVIDENCE.mkdir(exist_ok=True)
    if not KEY.exists():
        new_key()
    print("API key latihan tersedia. Nilai tidak ditampilkan.")


def build():
    prepare()
    run([sys.executable, "-m", "unittest", "-v", "test_app", "test_security", "test_policy", "test_scan_state"])
    run(["docker", "build", "--pull", "--build-arg", "APP_VERSION=" + VERSION, "-t", TAG, "."])
    image = run(["docker", "image", "inspect", TAG, "--format", "{{.Id}}"], capture=True).strip()
    archive = STATE / "image.tar"
    run(["docker", "image", "save", "-o", str(archive), image])
    data = {"image_id": image, "config_digest": config_digest(archive), "version": VERSION, "tag": TAG,
            "archive_sha256": sha(archive), "source_sha256": sha(ROOT / "app.py"), "built_at": now()}
    save(STATE / "image.json", data)
    # Hasil scan lama tidak berlaku untuk kandidat yang baru.
    save(EVIDENCE / "scan-manifest.json", {"status": "NOT_SCANNED", "image_id": image})
    print("Build dan ekspor selesai. Image ID:", image)


def up(recreate=False):
    args = compose() + ["up", "-d", "--wait", "--wait-timeout", "30"]
    if recreate:
        args.append("--force-recreate")
    run(args)


def admin(key=None):
    request = Request(BASE + "/admin/check", headers={"X-API-Key": key} if key else {})
    try:
        response = urlopen(request, timeout=3)
    except HTTPError as error:
        response = error
    with response:
        return response.code, json.load(response)


def check():
    result = wait_and_check(BASE, VERSION, "security-lab", timeout=10)
    assert admin()[0] == 401, "akses tanpa key belum ditolak"
    assert admin("wrong-training-key")[0] == 401, "key salah belum ditolak"
    status, body = admin(KEY.read_text().strip())
    assert status == 200 and body == {"authorized": True}, "key runtime tidak berfungsi"
    cid = run(compose() + ["ps", "-q", "app"], capture=True).strip()
    info = json.loads(run(["docker", "inspect", cid], capture=True))[0]
    expected = load(STATE / "image.json")["image_id"]
    assert info["Image"] == expected, "image container berbeda"
    hc = info["HostConfig"]
    assert hc.get("ReadonlyRootfs") is True
    assert "ALL" in [x.upper() for x in hc.get("CapDrop", [])]
    assert any("no-new-privileges" in x for x in hc.get("SecurityOpt", []))
    probe = """import os, json
from pathlib import Path
try:
    Path('/app/write-probe').write_text('x')
    denied = False
except OSError:
    denied = True
Path('/tmp/write-probe').write_text('x')
Path('/tmp/write-probe').unlink()
assert os.getuid() == 10001 and denied
print(json.dumps({'uid': os.getuid(), 'app_write_denied': denied, 'tmp_write': 'PASS'}))
"""
    runtime = json.loads(run(compose() + ["exec", "-T", "app", "python", "-c", probe], capture=True))
    result.update({"secret_checks": "PASS", "hardening": runtime, "image_id": expected, "checked_at": now()})
    save(EVIDENCE / "runtime-check.json", result)
    print(json.dumps(result, indent=2))


def rotate():
    old = KEY.read_text().strip()
    new_key()
    up(recreate=True)
    wait_and_check(BASE, VERSION, "security-lab", timeout=10)
    assert admin(old)[0] == 401, "key lama masih diterima"
    assert admin(KEY.read_text().strip())[0] == 200, "key baru tidak diterima"
    save(EVIDENCE / "rotation.json", {"time": now(), "old_key": "REJECTED", "new_key": "ACCEPTED"})
    print("ROTATION PASS: key lama ditolak, key baru diterima. Nilai tidak ditampilkan.")


def scan():
    image = load(STATE / "image.json")
    if sha(STATE / "image.tar") != image["archive_sha256"]:
        raise ValueError("arsip image berubah")
    save(EVIDENCE / "scan-manifest.json", {"status": "RUNNING", "image_id": image["image_id"]})
    for name in ["sbom.cdx.json", "vulnerabilities.json", "gate.json"]:
        (EVIDENCE / name).unlink(missing_ok=True)
    try:
        run(["docker", "pull", SCANNER])
        references = json.loads(run(["docker", "image", "inspect", SCANNER, "--format", "{{json .RepoDigests}}"], capture=True))
        pinned = next(x for x in references if "aquasec/trivy@sha256:" in x)
        runner = ["docker", "run", "--rm", "--mount", "type=bind,source=" + str(STATE.resolve()) + ",target=/input,readonly",
                  "--mount", "type=bind,source=" + str(EVIDENCE.resolve()) + ",target=/reports",
                  "--mount", "type=volume,source=sdi11-trivy-cache,target=/root/.cache/", pinned]
        tool = run(runner + ["--version"], capture=True).strip()
        run(runner + ["image", "--input", "/input/image.tar", "--format", "cyclonedx", "--output", "/reports/sbom.cdx.json"])
        run(runner + ["image", "--input", "/input/image.tar", "--scanners", "vuln", "--format", "json",
                      "--exit-code", "0", "--output", "/reports/vulnerabilities.json"])
        report = load(EVIDENCE / "vulnerabilities.json")
        evaluate(report)  # Validasi bentuk report sebelum mencatat scan selesai.
        if report["Metadata"]["ImageID"] != report_image_id(image):
            raise ValueError("image ID pada laporan berbeda")
        sbom = load(EVIDENCE / "sbom.cdx.json")
        if sbom.get("bomFormat") != "CycloneDX" or not sbom.get("components"):
            raise ValueError("SBOM tidak valid/kosong")
        tool = run(runner + ["--version"], capture=True).strip()
        save(EVIDENCE / "scan-manifest.json", {"status": "COMPLETE", **image, "scanned_at": now(),
             "scanner": pinned, "tool_info": tool,
             "report_sha256": sha(EVIDENCE / "vulnerabilities.json"), "sbom_sha256": sha(EVIDENCE / "sbom.cdx.json")})
        print("SCAN COMPLETE. Jalankan gate untuk keputusan policy.")
    except Exception:
        save(EVIDENCE / "scan-manifest.json", {"status": "ERROR", "image_id": image["image_id"], "time": now()})
        raise


def gate():
    save(EVIDENCE / "gate.json", {"decision": "ERROR", "reason": "verification incomplete", "time": now()})
    manifest = load(EVIDENCE / "scan-manifest.json")
    image = load(STATE / "image.json")
    if manifest.get("status") != "COMPLETE" or manifest.get("image_id") != image["image_id"]:
        raise ValueError("scan kandidat belum lengkap")
    for field, file in [("report_sha256", EVIDENCE / "vulnerabilities.json"),
                        ("sbom_sha256", EVIDENCE / "sbom.cdx.json"),
                        ("archive_sha256", STATE / "image.tar")]:
        if manifest.get(field) != sha(file):
            raise ValueError("bukti berubah: " + file.name)
    report = load(EVIDENCE / "vulnerabilities.json")
    if report.get("Metadata", {}).get("ImageID") != report_image_id(image):
        raise ValueError("laporan bukan milik kandidat ini")
    result = evaluate(report)
    save(EVIDENCE / "gate.json", {"time": now(), "image_id": image["image_id"], **result})
    print(json.dumps(result, indent=2))
    return 1 if result["decision"] == "BLOCK" else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["prepare", "build", "up", "check", "rotate", "scan", "gate", "down"])
    args = parser.parse_args()
    os.chdir(ROOT)
    if args.command == "down":
        run(compose() + ["down"])
    elif args.command == "gate":
        return gate()
    else:
        globals()[args.command]()
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, RuntimeError, AssertionError, KeyError, StopIteration, subprocess.CalledProcessError) as error:
        print("ERROR:", str(error), file=sys.stderr)
        raise SystemExit(2)
