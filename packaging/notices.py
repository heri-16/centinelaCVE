"""Writes the licences of everything shipped inside the packages. Usage: notices.py <deps.json> <nuget folder> <runtime pack> <ofl text>"""
import json
import pathlib
import re
import sys

deps, nuget, runtime, ofl = (pathlib.Path(a) for a in sys.argv[1:5])
# Reviewed as compatible with GPL-3.0-or-later. Anything else stops the build until someone looks at it.
ALLOWED = {"MIT", "Apache-2.0"}


def tag(text, name):
    found = re.search(rf"<{name}[^>]*>(.*?)</{name}>", text, re.S)
    return found[1].strip() if found else ""


out, texts = [], {}
for name, library in sorted(json.loads(deps.read_text())["libraries"].items(), key=lambda p: p[0].lower()):
    if library["type"] != "package":
        continue
    folder = nuget / library["path"]
    spec = next(folder.glob("*.nuspec")).read_text(encoding="utf-8-sig")
    licence = tag(spec, "license")
    if name.startswith("Microsoft.ICU.ICU4C.Runtime"):
        licence = "ICU licence (Unicode)"
    elif name.startswith("Avalonia.Angle.Windows.Natives"):
        if ".win-" not in runtime.parent.name:
            continue  # Only used on Windows; none of its files are shipped.
        licence = "BSD-3-Clause (ANGLE)"
    elif licence not in ALLOWED:
        sys.exit(f"Licence not reviewed: {name}: {licence or 'none declared'}")
    out.append(f"{name.replace('/', ' ')}\n  {licence}. {tag(spec, 'copyright') or tag(spec, 'authors')}")
    for f in sorted(folder.iterdir()):
        if f.is_file() and re.match(r"(licen[cs]e|third.?party|notice)", f.name, re.I):
            texts.setdefault(f.read_text(encoding="utf-8-sig", errors="replace").strip(), []).append(name)

print("CentinelaCVE is free software under the GNU General Public License, version 3 or later.")
print("Its packages include the following components.\n")
print("\n".join(out))
print("\nInter typeface, inside Avalonia.Fonts.Inter\n  SIL Open Font License 1.1. Copyright 2016 The Inter Project Authors")
print(".NET runtime\n  MIT. Copyright (c) .NET Foundation and Contributors")
print("SQLite, inside SQLitePCLRaw.lib.e_sqlite3\n  Public domain")
rule = "\n" + "=" * 78 + "\n"
print(rule + "Apache License 2.0: see the file Apache-2.0.txt")
print(rule + "SIL Open Font License 1.1\n\n" + ofl.read_text())
# The first one is also the full text of the MIT licence named above.
for f in ("LICENSE.TXT", "THIRD-PARTY-NOTICES.TXT"):
    print(rule + "MIT License, .NET runtime: " + f + "\n\n" + (runtime / f).read_text(encoding="utf-8-sig", errors="replace"))
for text, names in texts.items():
    print(rule + ", ".join(names) + "\n\n" + text)
