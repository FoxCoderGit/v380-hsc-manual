"""Verify the public tree against its manifest and validate relative documentation links."""
import hashlib
import json
from pathlib import Path
import re
from urllib.parse import unquote, urlsplit


ROOT = Path(__file__).resolve().parents[1]
EXPECTED = json.loads((ROOT / "SOURCE_MANIFEST.json").read_text(encoding="utf-8"))["sha256"]
FORBIDDEN = {".apk", ".apks", ".dex", ".so", ".bin", ".pem", ".key", ".log", ".mp4",
             ".wav", ".jpg", ".png", ".mkv", ".sqlite", ".db", ".pcap", ".pcapng"}
SKIP = {".git", ".venv", "__pycache__", "dist", "build"}


def main():
    errors = []
    seen = set()
    for path in ROOT.rglob("*"):
        relative = path.relative_to(ROOT)
        if SKIP.intersection(relative.parts) or any(p.endswith(".egg-info") for p in relative.parts):
            continue
        if not path.is_file() or path == ROOT / "SOURCE_MANIFEST.json":
            continue
        name = relative.as_posix()
        seen.add(name)
        if path.is_symlink() or path.suffix.lower() in FORBIDDEN or path.name.startswith(".env"):
            errors.append(f"Unexpected payload: {name}")
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeError:
            errors.append(f"Unexpected binary: {name}")
            continue
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
        if EXPECTED.get(name) != digest:
            errors.append(f"Unlisted file or hash mismatch: {name}")
        if re.search(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", text):
            errors.append(f"Private key material: {name}")
        if path.suffix == ".md":
            for value in re.findall(r"\]\(([^)]+)\)", re.sub(r"```.*?```", "", text, flags=re.S)):
                link = urlsplit(value.strip())
                if link.scheme or not link.path:
                    continue
                destination = (path.parent / unquote(link.path)).resolve()
                if not destination.is_relative_to(ROOT) or not destination.exists():
                    errors.append(f"Broken local link: {name} -> {value}")
    errors.extend(f"Missing: {name}" for name in sorted(set(EXPECTED) - seen))
    if errors:
        raise SystemExit("\n".join(errors))
    print(f"Publication checks passed for {len(seen)} files")


if __name__ == "__main__":
    main()
