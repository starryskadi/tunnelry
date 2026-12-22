#!/usr/bin/env python3
"""Collects the licence texts of everything built into Tunnelry.   scripts/licenses.py [target] > THIRD-PARTY-LICENSES.txt"""
import collections, json, pathlib, subprocess, sys

meta = json.loads(subprocess.run(
    ["cargo", "metadata", "--format-version", "1", "--locked", "--filter-platform", sys.argv[1] if len(sys.argv) > 1 else "aarch64-apple-darwin"],
    check=True, capture_output=True, encoding="utf-8").stdout)
texts = collections.defaultdict(list)
for p in sorted(meta["packages"], key=lambda p: p["name"]):
    if not p["source"]:
        continue  # Tunnelry itself
    files = sorted(f for f in pathlib.Path(p["manifest_path"]).parent.iterdir()
                   if f.is_file() and f.name.upper().startswith(("LICENSE", "LICENCE", "COPYING", "NOTICE", "UNLICENSE")))
    text = "\n\n".join(f.read_text(encoding="utf-8", errors="replace").strip() for f in files) or "(no licence file in the package)"
    texts[text].append(f"{p['name']} {p['version']} ({p['license']}) {p['repository'] or ''}".strip())
sys.stdout.reconfigure(encoding="utf-8")
print("Tunnelry contains the following open source packages.\n")
for text, names in sorted(texts.items(), key=lambda t: t[1]):
    print("=" * 100, *names, "-" * 100, text, "", sep="\n")
