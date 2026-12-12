#!/usr/bin/env python3
"""Print the newest crash report of Apple's Virtualization service written
after a given Unix time: exception, termination and the crashing thread.

    crash-summary.py <unix-seconds>
"""
import glob
import json
import os
import sys

since = float(sys.argv[1]) if len(sys.argv) > 1 else 0
reports = sorted(
    (p for p in glob.glob(os.path.expanduser(
        "~/Library/Logs/DiagnosticReports/com.apple.Virtualization.VirtualMachine*.ips"))
     if os.path.getmtime(p) >= since),
    key=os.path.getmtime)
if not reports:
    print("no new crash report of com.apple.Virtualization.VirtualMachine")
    sys.exit(0)
path = reports[-1]
print(path)
_, body = open(path).read().split("\n", 1)
b = json.loads(body)
for k in ("exception", "termination", "asi"):
    if k in b:
        print(k + ":", json.dumps(b[k])[:600])
images = b.get("usedImages", [])
thread = b["threads"][b.get("faultingThread", 0)]
for fr in thread.get("frames", [])[:20]:
    name = images[fr["imageIndex"]].get("name", "?") if fr.get("imageIndex", -1) < len(images) else "?"
    print(" ", name, fr.get("symbol", "?"), fr.get("symbolLocation", ""))
