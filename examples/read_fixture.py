"""Inspect the synthetic HSC payload from the repository root."""
from pathlib import Path

from client.v380_hsc import _decrypt_media


if __name__ == "__main__":
    fixture = Path(__file__).resolve().parents[1] / "fixtures/plain-media.hex"
    info, payload = _decrypt_media(bytes.fromhex(fixture.read_text()), 0, b"")
    print(info, payload.hex())
