"""Runs Volatility's own malware plugins on a demo sample and shows which of our nine test programs each one points at.
Also measures how long Fiber-X takes and how much memory it uses. First it changes the marker (context flags) inside every
paused fiber of the test programs and checks that Fiber-X still finds the hidden code. Usage: compare_plugins.py demo.elf"""
import collections, json, mmap, os, re, resource, struct, subprocess, sys, time
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODES = ("dormant", "running", "never", "rwx", "nested", "orphan", "benign", "many", "jit")
PLUGINS = {  # plugin: which of its rows count as a finding (these list only suspicious items unless a test is given)
    "windows.malware.malfind": None, "windows.malware.suspicious_threads": None, "windows.malware.hollowprocesses": None,
    "windows.malware.processghosting": None,
    "windows.malware.pebmasquerade": lambda r: r["PEB_ImageFilePath_Spoofed"] or r["PEB_CommandLine_Spoofed"], "windows.malware.direct_system_calls": None,
    "windows.malware.indirect_system_calls": None, "windows.suspended_threads": None,
    "windows.malware.ldrmodules": lambda r: r["InLoad"] is False and r["InMem"] is False}

def vol(image, plugin, *options):
    start, before = time.time(), resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    p = subprocess.run(["vol", "-q", "-r", "json", "-p", os.path.join(ROOT, "plugins"), "-f", image, plugin, *options], capture_output=True, text=True, timeout=1200)
    return p, time.time() - start, max(before, resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)

def change_markers(image, stack_pointers):
    """Overwrite the context flags of the fibers with these saved stack pointers, inside the image file. Returns the stack pointers found.
    A fiber can lie across two memory pages that are far apart in the file. Then its saved stack pointer (0x68 after the flags) cannot be
    seen from the flags, so the fiber is recognised by its stack limits instead (just before the flags)."""
    found = set()
    with open(image, "r+b") as fh, mmap.mmap(fh.fileno(), 0) as m:
        places = []
        for flags in (0x10000B, 0x10000F):
            pattern = struct.pack("<I", flags); pos = m.find(pattern)
            while pos != -1:
                if 0x50 <= pos < len(m) - 0x70: places.append((pos, *struct.unpack_from("<QQ", m, pos - 0x50), *struct.unpack_from("<Q", m, pos + 0x68)))
                pos = m.find(pattern, pos + 1)
        for pos, base, limit, rsp in places:
            if rsp in stack_pointers: found.add(rsp); m[pos:pos + 4] = b"\x01\0\0\0"
        for missing in stack_pointers - found:
            for pos, base, limit, rsp in places:
                if limit <= missing <= base and base - limit < 1 << 30 and m[pos:pos + 4] != b"\x01\0\0\0": found.add(missing); m[pos:pos + 4] = b"\x01\0\0\0"
    return found

def marker_test(image, pids):
    def rows():
        p = vol(image, "fiberx.FiberX", "--orphans")[0]; assert p.returncode == 0, p.stderr[-2000:]
        return json.loads(p.stdout)
    same = lambda r: (r["PID"], r["Fiber"], r["State"], r["Code"], r["Suspicious"])
    before = rows(); flagged = {pids.get(r["PID"], r["Process"]) for r in before if r["Suspicious"]}
    print(f"MARKER unchanged image: {len(before)} fibers, flagged {sorted(flagged)}, unusual markers {sum('context flags' in r['Evidence'] for r in before)}", flush=True)
    assert flagged == set(MODES[:6]) and not any("context flags" in r["Evidence"] for r in before)
    paused = {r["RSP"] for r in before if r["PID"] in pids and not r["TID"] and r["RSP"]}
    changed = change_markers(image, paused)
    print(f"MARKER changed in {len(changed)} of {len(paused)} paused fibers", flush=True); assert changed == paused
    after = rows(); warned = {r["RSP"] for r in after if "context flags" in r["Evidence"]}
    print(f"MARKER changed image: {len(after)} fibers, flagged {sorted({pids.get(r['PID'], r['Process']) for r in after if r['Suspicious']})}, warnings {len(warned)}", flush=True)
    assert sorted(map(same, after)) == sorted(map(same, before)) and warned == paused, "every fiber must still be found, with a warning"
    print("MARKER TEST PASSED", flush=True)

def main():
    image = sys.argv[1]; vol(image, "windows.info")  # prepares the symbols, so they do not count in the times
    for options in (("--suspicious",), ("--suspicious", "--orphans")):
        p, seconds, peak = vol(image, "fiberx.FiberX", *options)
        print(f"TIME {' '.join(options)}: {seconds:.0f} s, highest memory so far {peak / 1024:.0f} MB, {len(json.loads(p.stdout))} rows", flush=True)
    pids = {r["PID"]: re.search(r"fiber_demo\.exe\"?\s+(\w+)", r["Args"] or "")[1] for r in json.loads(vol(image, "windows.cmdline")[0].stdout) if r["Process"].startswith("fiber_demo") and r["Args"]}
    assert sorted(pids.values()) == sorted(MODES), pids
    copy = image + ".changed"; subprocess.run(["cp", image, copy], check=True)
    try: marker_test(copy, pids)
    finally: os.remove(copy)
    one = next(str(p) for p, m in pids.items() if m == "dormant")
    print(f"TIME one program with --pid: {vol(image, 'fiberx.FiberX', '--pid', one)[1]:.0f} s", flush=True)
    for plugin, test in {"fiberx.FiberX": lambda r: r["Suspicious"], **PLUGINS}.items():
        p, seconds, _ = vol(image, plugin, *(["--orphans"] if plugin.startswith("fiberx") else []))
        if p.returncode: print(f"COMPARE {plugin}: DID NOT RUN {p.stderr.strip()[-600:]}", flush=True); continue
        rows = json.loads(p.stdout)
        if rows and not any(k.lower() in ("pid", "process id") for k in rows[0]): print(f"COMPARE {plugin}: no PID column {list(rows[0])}"); continue
        key = next((k for k in (rows[0] if rows else {}) if k.lower() in ("pid", "process id")), None)
        hits = collections.Counter(pids[r[key]] for r in rows if r[key] in pids and (test is None or test(r)))
        other = sum(1 for r in rows if r[key] not in pids and (test is None or test(r)))
        print(f"COMPARE {plugin}: hides code {[m for m in MODES[:6] if hits[m]]}, normal {[m for m in MODES[6:] if hits[m]]}, rows for other programs {other}, {seconds:.0f} s", flush=True)

if __name__ == "__main__": main()
