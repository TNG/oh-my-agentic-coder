#!/usr/bin/env python3
"""Print the newest crash report of Apple's Virtualization service written
after a given Unix time: exception, termination, any message fields, and
the crashing thread with function names looked up with atos where the
report has none.

    crash-summary.py <unix-seconds>      # 0 for the newest report at all
"""
import glob
import json
import os
import subprocess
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
header, body = open(path).read().split("\n", 1)
b = json.loads(body)
print("os:", json.loads(header).get("os_version", "?"))
for k in ("exception", "termination", "asi", "ktriageinfo", "lastExceptionBacktrace"):
    if k in b:
        print(k + ":", json.dumps(b[k])[:800])
print("other fields:", ", ".join(sorted(k for k in b if k not in ("threads", "usedImages"))))

images = b.get("usedImages", [])
thread = b["threads"][b.get("faultingThread", 0)]
print("crashing thread:", thread.get("name") or thread.get("queue") or "?")


def atos(image, offset):
    image_path = image.get("path")
    if not image_path or "base" not in image:
        return ""
    base = image["base"]
    try:
        out = subprocess.run(
            ["atos", "-o", image_path, "-arch", image.get("arch", "arm64e"),
             "-l", hex(base), hex(base + offset)],
            capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired) as e:
        return f"(atos: {e})"
    return (out.stdout or out.stderr).strip()


for fr in thread.get("frames", [])[:20]:
    idx = fr.get("imageIndex", -1)
    image = images[idx] if 0 <= idx < len(images) else {}
    name = image.get("name", "?")
    symbol = fr.get("symbol")
    offset = fr.get("imageOffset", 0)
    if symbol:
        print(f"  {name} {symbol} +{fr.get('symbolLocation', 0)}")
    else:
        print(f"  {name} +{hex(offset)}  {atos(image, offset)}")
