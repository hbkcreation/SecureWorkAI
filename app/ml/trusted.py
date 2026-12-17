"""Only deserialize reviewed project bytes or artifacts created in this process."""
import hashlib
import io
from pathlib import Path

import joblib

PINS = {
    "live_synthetic_rf.joblib": [
        30767,
        "3d42b4fec3c8c0a099a1039c287b4d86dfa72eb63e11513bbf1b08ff03225c54"
    ],
    "securework_ids.joblib": [
        48171659,
        "5c1b3dd1db6c4a769a80ee0d53fe6d8c476ef404175d253170453307f06682b3"
    ],
    "UNSW_NB15_testing-set.csv": [
        15380800,
        "734fe6642edf758f7c94d7d9149426b49d202fe8e7bf0bef47392489c3c0a559"
    ],
    "UNSW_NB15_training-set.csv": [
        32293018,
        "bec7dd5ec88dc2a0ccc7a07879d338395ed7421750f675fd0339e07dfe0648fa"
    ]
}


_generated = set()


def save_owned(model, path, **options):
    buffer = io.BytesIO()
    joblib.dump(model, buffer, **options)
    raw = buffer.getvalue()
    Path(path).write_bytes(raw)
    _generated.add((len(raw), hashlib.sha256(raw).hexdigest()))


def verified_bytes(path, expected):
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError("Local asset not found")
    size = path.stat().st_size
    if size > 128 * 1024 * 1024:
        raise ValueError("Unexpected asset size")
    with path.open("rb") as stream:
        raw = stream.read(size+1)
    identity = (len(raw), hashlib.sha256(raw).hexdigest())
    if identity != tuple(PINS[expected]) and identity not in _generated:
        raise ValueError("Unrecognized asset digest. Use the reviewed local release.")
    return raw


def load_owned(path, expected="securework_ids.joblib"):
    return joblib.load(io.BytesIO(verified_bytes(path, expected)))
