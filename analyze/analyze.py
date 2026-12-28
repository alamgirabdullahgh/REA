#!/usr/bin/env python3
"""REA analyzer: static analysis of an APK you own. Writes report.md + report.json.
Needs only Python 3. If apktool / jadx are on PATH (or given), manifest and class stats are added.
Secrets found are always masked in the report."""
import argparse, collections, hashlib, json, math, os, re, shutil, subprocess, sys, tempfile, zipfile
import xml.etree.ElementTree as ET

ANS = "{http://schemas.android.com/apk/res/android}"
TEXT_EXT = {".js", ".mjs", ".json", ".html", ".htm", ".css", ".xml", ".txt", ".md", ".svg", ".properties", ".map", ".csv", ".yml", ".yaml", ".config"}
MEDIA_MAGIC = [(b"\x89PNG", "png"), (b"\xff\xd8\xff", "jpg"), (b"RIFF", "riff/webp/wav"), (b"ID3", "mp3"), (b"\xff\xfb", "mp3"),
               (b"\xff\xf3", "mp3"), (b"%PDF", "pdf"), (b"OggS", "ogg"), (b"wOF", "font"), (b"\x00\x01\x00\x00", "ttf"),
               (b"PK\x03\x04", "zip"), (b"\x1a\x45\xdf\xa3", "webm"), (b"\x00\x00\x00", "mp4/other"), (b"GIF8", "gif"), (b"\x1f\x8b", "gzip"), (b"fLaC", "flac")]

SECRET_PATTERNS = [
    ("Google API key (AIza…)", r"AIza[0-9A-Za-z_\-]{35}", "medium", "Firebase/Google web keys are public by design, but restrict them in Cloud Console."),
    ("GitHub token", r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,}", "critical", "Revoke immediately."),
    ("AWS access key id", r"\bAKIA[0-9A-Z]{16}\b", "critical", "Revoke and rotate."),
    ("Private key block", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |)PRIVATE KEY-----", "critical", "Remove from the app."),
    ("Slack token", r"xox[baprs]-[0-9A-Za-z\-]{10,}", "critical", "Revoke."),
    ("Stripe live key", r"sk_live_[0-9a-zA-Z]{20,}", "critical", "Roll the key."),
    ("OpenAI/Anthropic-style key", r"sk-(?:ant-)?[A-Za-z0-9_\-]{32,}", "critical", "Revoke."),
    ("Google OAuth client secret", r"GOCSPX-[A-Za-z0-9_\-]{20,}", "critical", "Rotate."),
    ("JWT", r"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}", "high", "Check if long-lived."),
    ("Generic secret assignment", r"(?i)(?:api[_-]?key|secret|passw(?:or)?d|token|authorization)[\"'\s]*[:=][\s\"']*([A-Za-z0-9_\-/+=]{20,})", "low", "Likely a false positive unless the value is real."),
]
URL_RE = re.compile(rb"https?://([A-Za-z0-9.\-]{4,80})")

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()

def entropy(b):
    if not b: return 0.0
    c = collections.Counter(b); n = len(b)
    return -sum(v / n * math.log2(v / n) for v in c.values())

def mask(s):
    s = s.strip()
    return (s[:4] + "…" + "*" * 4 + f" ({len(s)} chars)") if len(s) > 8 else "****"

def human(n):
    for u in ("B", "KB", "MB", "GB"):
        if n < 1024 or u == "GB": return f"{n:.1f} {u}" if u != "B" else f"{n} B"
        n /= 1024

def group(name):
    if re.match(r"classes\d*\.dex$", name): return "Code (dex)"
    if name.startswith("lib/"): return "Native libs (.so)"
    if name.startswith("assets/"): return "Assets"
    if name.startswith("res/") or name == "resources.arsc": return "Resources"
    if name.startswith("META-INF/"): return "Signing"
    return "Other"

def run(cmd, timeout=900):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except Exception as e:
        return None

def parse_manifest(path):
    root = ET.parse(path).getroot()
    app = root.find("application")
    uses = root.find("uses-sdk")
    info = {"package": root.get("package"), "versionName": root.get(ANS + "versionName"), "versionCode": root.get(ANS + "versionCode"),
            "minSdk": uses.get(ANS + "minSdkVersion") if uses is not None else None, "targetSdk": uses.get(ANS + "targetSdkVersion") if uses is not None else None,
            "permissions": sorted(p.get(ANS + "name") for p in root.findall("uses-permission")),
            "debuggable": app.get(ANS + "debuggable") if app is not None else None,
            "allowBackup": app.get(ANS + "allowBackup") if app is not None else None,
            "cleartext": app.get(ANS + "usesCleartextTraffic") if app is not None else None, "exported": []}
    if app is not None:
        for kind in ("activity", "service", "receiver", "provider"):
            for c in app.findall(kind):
                exp = c.get(ANS + "exported")
                has_filter = c.find("intent-filter") is not None
                if (exp == "true" or (exp is None and has_filter)) and not c.get(ANS + "permission"):
                    info["exported"].append(f"{kind}: {c.get(ANS + 'name')}")
    return info

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("apk"); ap.add_argument("--out", default="out")
    ap.add_argument("--apktool", default=os.environ.get("APKTOOL", "")); ap.add_argument("--jadx", default=os.environ.get("JADX", "jadx"))
    ap.add_argument("--label", default="")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    R = {"file": os.path.basename(a.apk), "label": a.label, "size": os.path.getsize(a.apk), "sha256": sha256(a.apk)}
    z = zipfile.ZipFile(a.apk)
    infos = z.infolist()
    R["entries"] = len(infos); R["uncompressed"] = sum(i.file_size for i in infos)

    groups = collections.defaultdict(lambda: [0, 0])
    for i in infos:
        g = groups[group(i.filename)]; g[0] += 1; g[1] += i.compress_size
    R["groups"] = {k: {"files": v[0], "bytes": v[1]} for k, v in sorted(groups.items(), key=lambda kv: -kv[1][1])}
    R["biggest"] = [(i.filename, i.compress_size) for i in sorted(infos, key=lambda i: -i.compress_size)[:15]]

    names = [i.filename for i in infos]
    fw = []
    if any(n.startswith("assets/public/") for n in names) and "assets/capacitor.config.json" in names: fw.append("Capacitor (WebView app: the web source is inside assets/public)")
    elif any(n.startswith("assets/public/") for n in names): fw.append("WebView app with assets/public (Capacitor-like)")
    if any(n.startswith("assets/www/") for n in names): fw.append("Cordova (assets/www)")
    if any("libflutter.so" in n for n in names) or any(n.startswith("assets/flutter_assets/") for n in names): fw.append("Flutter")
    if any("libreactnativejni.so" in n for n in names) or "assets/index.android.bundle" in names: fw.append("React Native")
    if any("libunity.so" in n for n in names): fw.append("Unity")
    if any(n.startswith("kotlin/") for n in names): fw.append("Kotlin (runtime files present)")
    R["frameworks"] = fw or ["Plain native Android (Java/Kotlin)"]
    R["abis"] = sorted({n.split("/")[1] for n in names if n.startswith("lib/") and n.count("/") >= 2})
    R["so"] = sorted({os.path.basename(n) for n in names if n.endswith(".so")})
    R["signing_files"] = [n for n in names if n.startswith("META-INF/") and re.search(r"\.(RSA|DSA|EC|SF)$", n)]

    # file kinds: readable vs high-entropy unknown vs media
    readable, media, unknown_hi, ext_count = 0, 0, [], collections.Counter()
    secrets, hosts = [], collections.Counter()
    seen_secret = set()
    for i in infos:
        if i.is_dir(): continue
        ext = os.path.splitext(i.filename)[1].lower(); ext_count[ext or "(none)"] += 1
        if i.file_size == 0 or i.file_size > 80 * 1024 * 1024: continue
        data = z.read(i.filename)
        head = data[:65536]
        is_text = ext in TEXT_EXT
        scan = is_text or i.filename == "resources.arsc" or re.match(r"classes\d*\.dex$", i.filename) or ext in (".so", ".bin", ".dat", ".enc", "")
        if is_text:
            readable += 1
        else:
            kind = next((k for m, k in MEDIA_MAGIC if head.startswith(m)), None)
            if kind or ext in (".png", ".webp", ".jpg", ".mp3", ".ogg", ".pdf", ".ttf", ".woff", ".woff2", ".mp4", ".wav", ".m4a", ".opus"):
                media += 1
            elif not i.filename.startswith(("res/", "META-INF/")) and not re.match(r"classes\d*\.dex$", i.filename) and ext not in (".so", ".prof", ".profm") and i.filename != "resources.arsc" and len(head) > 2048 and entropy(head) > 7.5:
                unknown_hi.append((i.filename, i.file_size, round(entropy(head), 2)))
        if scan and i.file_size <= 40 * 1024 * 1024:
            for m in URL_RE.finditer(data):
                hosts[m.group(1).decode("ascii", "ignore").lower()] += 1
            if not (ext in (".so",) ):
                txt = data.decode("latin-1")
                for label, pat, sev, note in SECRET_PATTERNS:
                    for m in re.finditer(pat, txt):
                        val = m.group(1) if m.groups() else m.group(0)
                        key = (label, val)
                        if key in seen_secret: continue
                        if label.startswith("Generic") and (entropy(val.encode()) < 3.5 or val.lower() in ("password", "authorization") or any(l != label and v == val for (l, v) in seen_secret)): continue
                        seen_secret.add(key)
                        secrets.append({"type": label, "severity": sev, "where": i.filename, "value": mask(val), "note": note})
    R["readable_files"] = readable; R["media_files"] = media
    R["high_entropy_unknown"] = sorted(unknown_hi, key=lambda x: -x[1])[:20]
    R["top_ext"] = ext_count.most_common(10)
    R["secrets"] = secrets
    ignore = ("schemas.android.com", "www.w3.org", "developer.android.com", "xmlpull.org", "apache.org", "example.com", "localhost")
    R["hosts"] = [(h, c) for h, c in hosts.most_common(60) if not any(h.endswith(x) for x in ignore)][:30]

    # apktool: manifest
    R["manifest"] = None; tmp = tempfile.mkdtemp()
    apktool = a.apktool or shutil.which("apktool")
    if apktool:
        cmd = (["java", "-jar", apktool] if apktool.endswith(".jar") else [apktool]) + ["d", "-f", "-s", "-o", os.path.join(tmp, "at"), a.apk]
        r = run(cmd)
        mf = os.path.join(tmp, "at", "AndroidManifest.xml")
        if r and os.path.exists(mf):
            try: R["manifest"] = parse_manifest(mf)
            except Exception as e: R["manifest_error"] = str(e)
        elif r: R["manifest_error"] = (r.stderr or r.stdout)[-300:]
    # jadx: class stats
    R["jadx"] = None
    jadx = shutil.which(a.jadx) if not os.path.isfile(a.jadx) else a.jadx
    if jadx:
        jo = os.path.join(tmp, "jx")
        run([jadx, "-q", "--no-res", "-j", "2", "-d", jo, a.apk], timeout=1500)
        src = os.path.join(jo, "sources")
        if os.path.isdir(src):
            classes, short, pk = 0, 0, collections.Counter()
            for dp, _, fs in os.walk(src):
                for f in fs:
                    if f.endswith(".java"):
                        classes += 1
                        if len(f[:-5]) <= 2: short += 1
                        pk[os.path.relpath(dp, src).split(os.sep)[0:2] and ".".join(os.path.relpath(dp, src).split(os.sep)[:2])] += 1
            R["jadx"] = {"classes": classes, "short_name_classes": short, "top_packages": pk.most_common(10)}
    shutil.rmtree(tmp, ignore_errors=True)

    json.dump(R, open(os.path.join(a.out, "report.json"), "w"), ensure_ascii=False, indent=1)
    open(os.path.join(a.out, "report.md"), "w", encoding="utf-8").write(render(R))
    print(render(R)[:1500])

def findings(R):
    F, m = [], R["manifest"]
    for s in R["secrets"]:
        if s["severity"] in ("critical", "high"): F.append(f"- **{s['severity'].upper()}**: {s['type']} in `{s['where']}`. {s['note']}")
    if any(s["severity"] == "medium" for s in R["secrets"]): F.append("- Google/Firebase web key present (normal). Make sure it is restricted to your app and the APIs you use.")
    if m:
        if m["debuggable"] == "true": F.append("- **HIGH**: app is debuggable.")
        if m["allowBackup"] == "true": F.append("- allowBackup is on: app data can be copied out with adb backup. Set it to false if the data is private.")
        if m["cleartext"] == "true": F.append("- Cleartext (http) traffic is allowed.")
        P = set(m["permissions"])
        for perm, why in (("android.permission.REQUEST_INSTALL_PACKAGES", "can install APKs (needed for self-update; Play Store restricts it)"),
                          ("android.permission.ACCESS_BACKGROUND_LOCATION", "background location (Play Store review needed)"),
                          ("android.permission.SCHEDULE_EXACT_ALARM", "exact alarms (user may need to allow it)")):
            if perm in P: F.append(f"- Permission `{perm.split('.')[-1]}`: {why}.")
        if m["exported"]: F.append(f"- {len(m['exported'])} exported component(s) without a permission; check each is meant to be public.")
    if R["readable_files"] > 50 and not R["high_entropy_unknown"]: F.append(f"- {R['readable_files']} readable text files (JS/HTML/JSON). Anyone can unzip the APK and read your web source and data. Nothing is encrypted.")
    if R["high_entropy_unknown"]: F.append(f"- {len(R['high_entropy_unknown'])} high-entropy file(s) of unknown format: possibly encrypted or packed.")
    return F

def render(R):
    L = [f"# REA report: {R['label'] or R['file']}", "",
         f"- File: `{R['file']}`  \n- Size: {human(R['size'])} (unpacked {human(R['uncompressed'])}, {R['entries']} files)  \n- SHA-256: `{R['sha256']}`", ""]
    m = R["manifest"]
    L += ["## Key findings", ""] + (findings(R) or ["- Nothing notable."]) + ["", "## Summary", ""]
    crit = [s for s in R["secrets"] if s["severity"] in ("critical", "high")]
    L.append(f"- Frameworks: {', '.join(R['frameworks'])}")
    if m: L.append(f"- Package `{m['package']}` v{m['versionName']} ({m['versionCode']}), minSdk {m['minSdk']}, targetSdk {m['targetSdk']}")
    L.append(f"- Possible secrets: **{len(crit)} serious**, {len(R['secrets']) - len(crit)} minor" if R["secrets"] else "- Possible secrets: none found")
    L.append(f"- Readable text files: {R['readable_files']}, media: {R['media_files']}, high-entropy unknown (maybe encrypted/packed): {len(R['high_entropy_unknown'])}")
    L.append("")
    L += ["## Size by part", "", "| Part | Files | Compressed |", "|---|---:|---:|"]
    L += [f"| {k} | {v['files']} | {human(v['bytes'])} |" for k, v in R["groups"].items()]
    L += ["", "Biggest files:", ""] + [f"- `{n}`: {human(s)}" for n, s in R["biggest"]]
    L += ["", "## Secrets scan (values masked)", ""]
    if R["secrets"]:
        L += ["| Severity | Type | Where | Value | Note |", "|---|---|---|---|---|"]
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        for s in sorted(R["secrets"], key=lambda s: order[s["severity"]])[:60]:
            L.append(f"| {s['severity']} | {s['type']} | `{s['where']}` | `{s['value']}` | {s['note']} |")
    else: L.append("Nothing matched the known patterns.")
    L += ["", "## Manifest", ""]
    if m:
        L += [f"- allowBackup: {m['allowBackup']}, debuggable: {m['debuggable']}, cleartext traffic: {m['cleartext']}", "", "Permissions:", ""] + [f"- `{p}`" for p in m["permissions"]]
        L += ["", "Exported components without a permission:", ""] + ([f"- {e}" for e in m["exported"]] or ["- none"])
    else: L.append("Manifest not read (apktool not available)." + (f" {R.get('manifest_error','')}" if R.get('manifest_error') else ""))
    L += ["", "## Protection check", "",
          "Readable text files can be read by anyone who unzips the APK. High-entropy files with unknown format are the ones that may be encrypted or packed:", ""]
    L += [f"- `{n}` {human(s)} (entropy {e})" for n, s, e in R["high_entropy_unknown"]] or ["- none found"]
    L += ["", f"Native libraries: {', '.join(R['so']) or 'none'} (ABIs: {', '.join(R['abis']) or '-'})", f"Signature files: {', '.join(R['signing_files']) or 'none (v2/v3 block only)'}"]
    if R["jadx"]:
        j = R["jadx"]; L += ["", f"Code: {j['classes']} classes decompiled, {j['short_name_classes']} with 1-2 letter names ({'obfuscated' if j['classes'] and j['short_name_classes'] / j['classes'] > .3 else 'mostly readable names'})", "", "Top packages:", ""] + [f"- `{p}` ({c})" for p, c in j["top_packages"]]
    L += ["", "## Hosts the app talks to (from strings)", ""] + [f"- `{h}` ({c})" for h, c in R["hosts"]]
    L += ["", "---", "Static analysis only. The app was never run. Only use on apps you own."]
    return "\n".join(L) + "\n"

if __name__ == "__main__":
    main()
