"""Build and lock the current first-party scanner for the local Linux analyzer."""
from hashlib import sha256
from pathlib import Path
import json
import os
import subprocess

root = Path(__file__).resolve().parents[1]
source = Path(os.environ.get("ENCRYPP_SOURCE_DIR", str(root.parents[1] / "Encryp")))
binary = root / "services" / "analyzer" / "bin" / "scanner"
binary.parent.mkdir(parents=True, exist_ok=True)
env = os.environ.copy()
env.update(CGO_ENABLED="0", GOOS="linux", GOARCH="amd64")
subprocess.run(["go", "build", "-buildvcs=false", "-tags", "gotreesitter_no_copyleft", "-trimpath", "-o", str(binary), "."],
               cwd=source, env=env, check=True)
commit = subprocess.check_output(["git", "-c", f"safe.directory={source}", "rev-parse", "HEAD"], cwd=source, text=True).strip()
lock = {"source_commit": commit, "architecture": "linux/amd64", "sha256": sha256(binary.read_bytes()).hexdigest(),
        "build_tags": ["gotreesitter_no_copyleft"], "cgo": False}
(root / "scanner.lock").write_text(json.dumps(lock, indent=2) + "\n", encoding="utf-8")
print("Built and locked the first-party Linux scanner.")
