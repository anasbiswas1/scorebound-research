"""Dataset downloads into DRIVE_ROOT/datasets with a manifest of sizes and checksums (plan v3, 5.1; amendment 1).

Raw files never enter the repository. Each source is fetched once; a file already present with the recorded size is
reused. Kaggle needs the KAGGLE_USERNAME and KAGGLE_KEY secrets; the CIC bucket is public; GitHub needs nothing.
"""
from __future__ import annotations

import hashlib
import json
import os
import urllib.request
from pathlib import Path

import config


def sha256(path, limit_bytes=None):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        read = 0
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
            read += len(chunk)
            if limit_bytes and read >= limit_bytes:
                break
    return h.hexdigest()


def _record(manifest, key, path, source):
    path = Path(path)
    manifest[key] = {"path": str(path), "bytes": path.stat().st_size, "sha256_first_64MiB": sha256(path, 64 << 20),
                     "source": source}
    return path


def _secret(name):
    value = os.environ.get(name)
    if value:
        return value
    try:
        from google.colab import userdata                          # Colab only
        return userdata.get(name)
    except Exception:
        return None


def kaggle_credentials():
    """Kaggle credentials from the environment or Colab secrets: KAGGLE_API_TOKEN, or KAGGLE_USERNAME with KAGGLE_KEY.
    Returns a short description of what was found, or None."""
    token = _secret("KAGGLE_API_TOKEN")
    if token:
        os.environ["KAGGLE_API_TOKEN"] = token
        return "api token"
    user, key = _secret("KAGGLE_USERNAME"), _secret("KAGGLE_KEY")
    if user and key:
        os.environ["KAGGLE_USERNAME"], os.environ["KAGGLE_KEY"] = user, key
        return "username and key"
    return None


def fetch_oran(dest: Path, manifest: dict):
    """NetsLab-5G-ORAN-IDD summary files through the Kaggle API (one call per file)."""
    dest.mkdir(parents=True, exist_ok=True)
    missing = [f for f in config.ORAN_FILES if not (dest / f).exists()]
    if missing:
        if kaggle_credentials() is None:
            raise RuntimeError("Kaggle credentials missing: add KAGGLE_API_TOKEN (or KAGGLE_USERNAME and KAGGLE_KEY) to the Colab secrets")
        from kaggle.api.kaggle_api_extended import KaggleApi
        api = KaggleApi()
        api.authenticate()
        for f in missing:
            ok = api.dataset_download_file(config.KAGGLE_DATASET, f, path=str(dest), quiet=True)
            zipped = dest / (f + ".zip")
            if zipped.exists():                                     # the API serves some files zipped
                import zipfile
                with zipfile.ZipFile(zipped) as z:
                    z.extractall(dest)
                zipped.unlink()
            if not ok or not (dest / f).exists():
                raise RuntimeError(f"kaggle download of {f} failed")
    for f in config.ORAN_FILES:
        _record(manifest, f"oran/{f}", dest / f, f"kaggle:{config.KAGGLE_DATASET}")
    return dest


def fetch_cic(dest: Path, manifest: dict):
    """CSE-CIC-IDS2018 processed CSVs from the public bucket, unsigned."""
    dest.mkdir(parents=True, exist_ok=True)
    import boto3
    from botocore import UNSIGNED
    from botocore.config import Config
    s3 = boto3.client("s3", region_name=config.CIC_REGION, config=Config(signature_version=UNSIGNED))
    for f in config.CIC_FILES:
        target = dest / f
        if not target.exists():
            s3.download_file(config.CIC_BUCKET, config.CIC_PREFIX + f, str(target) + ".tmp")
            os.replace(str(target) + ".tmp", target)
        _record(manifest, f"cic/{f}", target, f"s3://{config.CIC_BUCKET}/{config.CIC_PREFIX}{f}")
    return dest


def fetch_github(dest: Path, manifest: dict):
    """ATT&CK STIX bundle and the Falco rules catalogue."""
    dest.mkdir(parents=True, exist_ok=True)
    for name, url in (("enterprise-attack.json", config.ATTACK_STIX_URL), ("falco_rules.yaml", config.FALCO_RULES_URL)):
        target = dest / name
        if not target.exists():
            urllib.request.urlretrieve(url, str(target) + ".tmp")
            os.replace(str(target) + ".tmp", target)
        _record(manifest, f"github/{name}", target, url)
    return dest


def fetch_all(datasets_root: Path = config.DATASETS):
    manifest = {}
    paths = {"oran": fetch_oran(datasets_root / "oran-idd", manifest),
             "cic": fetch_cic(datasets_root / "cic-ids2018", manifest),
             "github": fetch_github(datasets_root / "github", manifest)}
    return paths, manifest


def write_manifest(manifest, path):
    Path(path).write_text(json.dumps(manifest, indent=2, sort_keys=True))
