"""Copy only first-party corpus source trees into the local sample directory."""
from pathlib import Path
import os
import shutil

root = Path(__file__).resolve().parents[1]
source = Path(os.environ.get("ENCRYPP_SAMPLES_DIR", str(root.parents[1] / "Encryp" / "_workspace" / "test_repos")))
target = root / "samples"
excluded = {"ground_truth.jsonl", "cases.json", ".git"}
target.mkdir(exist_ok=True)
for project in source.iterdir():
    if not project.is_dir() or project.name.startswith(".") or project.name in {"tools", "__pycache__"}:
        continue
    dest = target / project.name
    if dest.exists():
        continue
    def skip(folder: str, names: list[str]) -> list[str]:
        return [n for n in names if n in excluded or (Path(folder) / n).is_symlink()]
    shutil.copytree(project, dest, ignore=skip, symlinks=False)
print("Copied first-party sample projects.")
