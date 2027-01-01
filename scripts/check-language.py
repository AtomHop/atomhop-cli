"""Catch untranslated copy and stale localized links before packaging."""

from pathlib import Path
import re
import subprocess

# Keep Unicode support in the product. This check only reads tracked source.
untranslated = re.compile(r"[\u3000-\u303f\u3040-\u30ff\u3400-\u9fff\uac00-\ud7af"
                          r"\uf900-\ufaff\uff01-\uff60\U00020000-\U000323af]"
                          r"|\.zh[-_]CN\b", re.IGNORECASE)
failures = []
paths = subprocess.check_output(["git", "ls-files", "-z"]).decode().split("\0")
for name in filter(None, paths):
    if untranslated.search(name):
        failures.append(name)
    if Path(name).suffix in {".icns", ".png"}:
        continue
    for number, line in enumerate(Path(name).read_text(encoding="utf-8").splitlines(), 1):
        if untranslated.search(line):
            failures.append(f"{name}:{number}")
if failures:
    raise SystemExit("Use English throughout the repository. Check " + ", ".join(failures))
print("No untranslated copy or localized links found.")
