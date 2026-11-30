"""Policy kelas: blokir semua HIGH/CRITICAL; report tidak valid adalah ERROR."""
import argparse
import json
from pathlib import Path

LEVELS = {"UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"}


def evaluate(report):
    if not isinstance(report, dict) or report.get("SchemaVersion") != 2:
        raise ValueError("schema laporan Trivy tidak sesuai")
    if report.get("ArtifactType") != "container_image":
        raise ValueError("target harus container_image")
    if not isinstance(report.get("Results"), list) or not report["Results"]:
        raise ValueError("hasil pemindaian tidak tersedia")
    if not isinstance(report.get("Metadata"), dict) or not report["Metadata"].get("ImageID"):
        raise ValueError("identitas image laporan tidak tersedia")
    counts = {level: 0 for level in sorted(LEVELS)}
    findings = []
    targets = 0
    for result in report["Results"]:
        if not isinstance(result, dict) or not result.get("Target"):
            raise ValueError("target laporan tidak valid")
        if result.get("Class") in ("os-pkgs", "lang-pkgs"):
            targets += 1
        vulnerabilities = result.get("Vulnerabilities")
        if vulnerabilities is None:
            vulnerabilities = []
        if not isinstance(vulnerabilities, list):
            raise ValueError("daftar kerentanan tidak valid")
        for item in vulnerabilities:
            if not isinstance(item, dict) or item.get("Severity") not in LEVELS:
                raise ValueError("severity temuan tidak valid")
            if not all(item.get(k) for k in ("VulnerabilityID", "PkgName", "InstalledVersion")):
                raise ValueError("identitas temuan tidak lengkap")
            level = item["Severity"]
            counts[level] += 1
            if level in {"HIGH", "CRITICAL"}:
                findings.append({k: item.get(k, "") for k in
                                 ("VulnerabilityID", "PkgName", "InstalledVersion", "FixedVersion", "Severity")})
    if targets == 0:
        raise ValueError("tidak ada target paket OS/bahasa yang dipindai")
    return {"decision": "BLOCK" if findings else "PASS", "counts": counts,
            "blocking_findings": findings,
            "note": "Jumlah per entri paket/target, bukan jumlah CVE unik. PASS terbatas pada policy ini."}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    args = parser.parse_args()
    try:
        result = evaluate(json.loads(args.report.read_text()))
    except (OSError, ValueError, TypeError) as error:
        print(json.dumps({"decision": "ERROR", "reason": str(error)}))
        return 2
    print(json.dumps(result, indent=2))
    return 1 if result["decision"] == "BLOCK" else 0


if __name__ == "__main__":
    raise SystemExit(main())
