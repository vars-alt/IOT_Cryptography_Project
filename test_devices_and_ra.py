"""
tests/test_devices_and_ra.py

Lightweight sanity tests that do NOT require Ganache to be running.
They cover the pure-Python pieces: IoTDevice crypto operations and the
RA's device ID generation algorithm.

Run with:
    python -m pytest tests/ -v
"""

import sys
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parent.parent))

from devices.iot_device import IoTDevice  # noqa: E402
from registration_authority.ra import generate_device_id  # noqa: E402


def test_x25519_shared_secret_matches():
    a = IoTDevice(name="A")
    b = IoTDevice(name="B")
    a.generate_x25519_keys()
    b.generate_x25519_keys()

    secret_a = a.compute_shared_secret(b.x25519_public_bytes)
    secret_b = b.compute_shared_secret(a.x25519_public_bytes)

    assert secret_a == secret_b
    assert len(secret_a) == 32


def test_ed25519_sign_and_verify():
    a = IoTDevice(name="A")
    a.generate_ed25519_keys()

    message = b"test message"
    signature = a.sign(message)

    assert a.verify(message, signature) is True
    assert a.verify(b"different message", signature) is False


def test_device_id_generation_is_deterministic_length():
    x_pub = b"\x01" * 32
    ed_pub = b"\x02" * 32

    device_id = generate_device_id(x_pub, ed_pub)
    assert isinstance(device_id, bytes)
    assert len(device_id) == 8  # matches paper's 8-byte ID (Table 7)


def test_device_id_generation_differs_for_different_keys():
    id1 = generate_device_id(b"\x01" * 32, b"\x02" * 32)
    id2 = generate_device_id(b"\x03" * 32, b"\x04" * 32)
    assert id1 != id2
