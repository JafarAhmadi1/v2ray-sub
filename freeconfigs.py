#!/usr/bin/env python3
"""
جمع‌آوری، تست واقعی (با xray) و دسته‌بندی کانفیگ‌های رایگان.

حالت ci    : روی GitHub Actions اجرا می‌شه. جمع می‌کنه، تست می‌کنه، خروجی می‌سازه.
حالت local : روی گوشی/لپ‌تاپ/سرور *داخل ایران* و روی اینترنت همون اپراتور اجرا می‌شه.
             نتیجه رو توی operators/<operator>.json ذخیره می‌کنه (بعدش commit/push).
"""
import argparse, base64, hashlib, ipaddress, json, os, random, shutil, socket, subprocess
import tempfile, time, urllib.parse as up, urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone, timedelta
from pathlib import Path

ROOT = Path(__file__).parent
OUT = ROOT / "output"
OPS = ROOT / "operators"
OPERATORS = {
    "mci": "MCI",        # همراه اول
    "irancell": "IRC",   # ایرانسل
    "tci": "TCI",        # مخابرات
    "rightel": "RTL",    # رایتل
}
TEST_URLS = ["http://www.gstatic.com/generate_204", "http://cp.cloudflare.com/generate_204"]
STALE = timedelta(days=3)  # نتیجه تست اپراتور بعد از ۳ روز منقضی می‌شه
SCHEMES = ("vmess://", "vless://", "trojan://", "ss://")
SYM = {True: "✓", False: "✗", None: "-"}


def b64d(s):
    s = s.strip().replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s).decode("utf-8", "ignore")


# ---------------------------------------------------------------- جمع‌آوری
def fetch(url):
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=30) as r:
            raw = r.read().decode("utf-8", "ignore")
    except Exception as e:
        print("FAIL", url, e)
        return []
    if "://" not in raw:
        try:
            raw = b64d(raw)
        except Exception:
            return []
    return [l.strip() for l in raw.splitlines() if l.strip().startswith(SCHEMES)]


# ---------------------------------------------------------------- پارس
def parse(link):
    try:
        scheme = link.split("://", 1)[0].lower()
        if scheme == "vmess":
            d = json.loads(b64d(link[8:]))
            p = {"proto": "vmess", "addr": d["add"], "port": int(d["port"]), "id": d["id"],
                 "aid": int(d.get("aid") or 0), "scy": d.get("scy") or "auto",
                 "net": d.get("net") or "tcp", "sec": d.get("tls") or "none",
                 "sni": d.get("sni") or d.get("host") or "", "host": d.get("host") or "",
                 "path": d.get("path") or "", "fp": d.get("fp") or "", "alpn": d.get("alpn") or "",
                 "type": d.get("type") or "none", "svc": d.get("path") or "", "mode": ""}
        elif scheme in ("vless", "trojan"):
            u = up.urlparse(link)
            q = {k: v[0] for k, v in up.parse_qs(u.query).items()}
            p = {"proto": scheme, "addr": u.hostname, "port": u.port,
                 "id": up.unquote(u.username or ""), "net": q.get("type", "tcp"),
                 "sec": q.get("security", "none" if scheme == "vless" else "tls"),
                 "sni": q.get("sni") or q.get("peer") or "", "host": q.get("host", ""),
                 "path": up.unquote(q.get("path", "")), "fp": q.get("fp", ""),
                 "alpn": q.get("alpn", ""), "flow": q.get("flow", ""), "pbk": q.get("pbk", ""),
                 "sid": q.get("sid", ""), "spx": up.unquote(q.get("spx", "")),
                 "svc": q.get("serviceName", ""), "mode": q.get("mode", ""),
                 "type": q.get("headerType", "none")}
        elif scheme == "ss":
            if "plugin" in link:
                return None
            body = link[5:].split("#")[0].split("?")[0]
            if "@" in body:
                ui, hp = body.rsplit("@", 1)
                ui = up.unquote(ui)
                if ":" not in ui:
                    ui = b64d(ui)
            else:
                ui, hp = b64d(body).rsplit("@", 1)
            method, pw = ui.split(":", 1)
            host, port = hp.rsplit(":", 1)
            p = {"proto": "ss", "addr": host.strip("[]"), "port": int(port), "id": pw,
                 "method": method, "net": "tcp", "sec": "none", "sni": "", "host": "",
                 "path": "", "svc": "", "mode": ""}
        else:
            return None
        if not p["addr"] or not p["port"] or not p["id"]:
            return None
        p["net"] = {"splithttp": "xhttp"}.get(p["net"], p["net"])
        p["link"] = link
        return p
    except Exception:
        return None


def key_of(p):
    parts = [p["proto"], p["addr"], p["port"], p["id"], p["net"], p["sec"],
             p["sni"], p["host"], p["path"], p.get("pbk", ""), p["svc"]]
    return hashlib.sha1("|".join(map(str, parts)).encode()).hexdigest()[:12]


def category(p):
    if p["sec"] == "reality":
        return "reality"
    if p["net"] == "grpc":
        return "grpc"
    if p["net"] in ("ws", "httpupgrade", "xhttp") and p["sec"] == "tls":
        return "cdn-ws"
    if p["proto"] == "ss":
        return "ss"
    if p["proto"] == "trojan":
        return "trojan"
    return "other"


def hint_of(p, cat):
    if p["sec"] == "reality":
        return "Reality"
    if cat == "cdn-ws":
        return "CDN"
    if p["sec"] == "tls":
        return "TLS"
    if p["proto"] != "ss" and p["sec"] in ("none", ""):
        return "NoTLS"
    return ""


# ---------------------------------------------------------------- تشخیص کشور
def resolve_ip(addr):
    addr = addr.strip().strip("[]")
    try:
        ipaddress.ip_address(addr)
        return addr
    except ValueError:
        pass
    try:
        return socket.getaddrinfo(addr, None, socket.AF_UNSPEC, socket.SOCK_STREAM)[0][4][0]
    except Exception:
        return None


def flag_of(cc):
    if not cc or len(cc) != 2 or not cc.isalpha():
        return "🌐"
    cc = cc.upper()
    return "".join(chr(0x1F1E6 + ord(c) - ord("A")) for c in cc) + " " + cc


def lookup_countries(configs):
    addrs = list({p["addr"] for p in configs})
    with ThreadPoolExecutor(16) as ex:
        addr_ip = dict(zip(addrs, ex.map(resolve_ip, addrs)))
    ips = list({ip for ip in addr_ip.values() if ip})
    ip_cc = {}
    for i in range(0, len(ips), 100):
        chunk = ips[i:i + 100]
        try:
            body = json.dumps([{"query": ip, "fields": "query,countryCode"} for ip in chunk]).encode()
            req = urllib.request.Request(
                "http://ip-api.com/batch",
                data=body,
                headers={"Content-Type": "application/json", "User-Agent": "Mozilla/5.0"},
            )
            with urllib.request.urlopen(req, timeout=15) as r:
                for item in json.loads(r.read().decode("utf-8", "ignore")):
                    if item.get("countryCode"):
                        ip_cc[item["query"]] = item["countryCode"].upper()
        except Exception as e:
            print("GEOIP WARN:", e)
        if i + 100 < len(ips):
            time.sleep(1)
    return {p["addr"]: ip_cc.get(addr_ip.get(p["addr"]), "") for p in configs}


# ---------------------------------------------------------------- ساخت outbound xray
def outbound(p):
    pr = p["proto"]
    a, port = p["addr"], p["port"]
    if pr == "vmess":
        o = {"protocol": "vmess", "settings": {"vnext": [{"address": a, "port": port, "users": [
            {"id": p["id"], "alterId": p["aid"], "security": p["scy"]}]}]}}
    elif pr == "vless":
        user = {"id": p["id"], "encryption": "none"}
        if p.get("flow"):
            user["flow"] = p["flow"]
        o = {"protocol": "vless", "settings": {"vnext": [{"address": a, "port": port, "users": [user]}]}}
    elif pr == "trojan":
        o = {"protocol": "trojan", "settings": {"servers": [{"address": a, "port": port, "password": p["id"]}]}}
    else:
        o = {"protocol": "shadowsocks", "settings": {"servers": [
            {"address": a, "port": port, "method": p["method"], "password": p["id"]}]}}
        return o
    net, sec = p["net"], p["sec"]
    if net not in ("tcp", "ws", "grpc", "httpupgrade", "xhttp"):
        return None
    st = {"network": net}
    if sec == "tls":
        tls = {"serverName": p["sni"] or p["host"] or a}
        if p.get("fp"):
            tls["fingerprint"] = p["fp"]
        if p.get("alpn"):
            tls["alpn"] = p["alpn"].split(",")
        st["security"], st["tlsSettings"] = "tls", tls
    elif sec == "reality":
        if not p.get("pbk"):
            return None
        st["security"] = "reality"
        st["realitySettings"] = {"serverName": p["sni"], "fingerprint": p.get("fp") or "chrome",
                                 "publicKey": p["pbk"], "shortId": p.get("sid", ""),
                                 "spiderX": p.get("spx", "")}
    elif sec not in ("none", ""):
        return None
    if net == "ws":
        st["wsSettings"] = {"path": p["path"] or "/", "headers": {"Host": p["host"]} if p["host"] else {}}
    elif net == "grpc":
        st["grpcSettings"] = {"serviceName": p["svc"]}
    elif net == "httpupgrade":
        st["httpupgradeSettings"] = {"path": p["path"] or "/", "host": p["host"]}
    elif net == "xhttp":
        st["xhttpSettings"] = {"path": p["path"] or "/", "host": p["host"], "mode": p.get("mode") or "auto"}
    elif net == "tcp" and p.get("type") == "http":
        return None
    o["streamSettings"] = st
    return o


# ---------------------------------------------------------------- تست واقعی
def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def test_one(p, xray, timeout=8):
    """برمی‌گردونه (ok, ms)"""
    ob = outbound(p)
    if not ob:
        return False, None
    port = free_port()
    cfg = {"log": {"loglevel": "none"},
           "inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": "socks",
                         "settings": {"udp": False}}],
           "outbounds": [ob]}
    d = tempfile.mkdtemp()
    f = os.path.join(d, "c.json")
    with open(f, "w") as fh:
        json.dump(cfg, fh)
    proc = subprocess.Popen([xray, "run", "-c", f], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        t0 = time.time()
        while True:
            if proc.poll() is not None or time.time() - t0 > 5:
                return False, None
            try:
                socket.create_connection(("127.0.0.1", port), 0.3).close()
                break
            except OSError:
                time.sleep(0.1)
        times = []
        for url in TEST_URLS:
            r = subprocess.run(["curl", "-s", "-o", os.devnull, "-m", str(timeout), "-x",
                                f"socks5h://127.0.0.1:{port}", "-w", "%{http_code} %{time_total}", url],
                               capture_output=True, text=True)
            parts = r.stdout.split()
            if len(parts) == 2 and parts[0] in ("204", "200"):
                times.append(float(parts[1]))
        return (True, int(min(times) * 1000)) if times else (False, None)
    except Exception:
        return False, None
    finally:
        proc.kill()
        proc.wait()
        shutil.rmtree(d, ignore_errors=True)


def run_tests(items, xray, workers):
    done = [0]

    def job(p):
        r = test_one(p, xray)
        done[0] += 1
        if done[0] % 50 == 0:
            print(f"  {done[0]}/{len(items)}", flush=True)
        return r

    with ThreadPoolExecutor(workers) as ex:
        return list(ex.map(job, items))


# ---------------------------------------------------------------- ذخیره/برچسب
def now():
    return datetime.now(timezone.utc)


def load_ops():
    OPS.mkdir(exist_ok=True)
    res = {}
    for o in OPERATORS:
        f = OPS / f"{o}.json"
        if not f.exists():
            f.write_text("{}")
        try:
            res[o] = json.loads(f.read_text())
        except Exception:
            res[o] = {}
    return res


def status(ops, o, key):
    r = ops[o].get(key)
    if not r:
        return None
    try:
        if now() - datetime.fromisoformat(r["t"]) > STALE:
            return None
    except Exception:
        return None
    return bool(r["ok"])


def set_name(link, name):
    if link.startswith("vmess://"):
        d = json.loads(b64d(link[8:]))
        d["ps"] = name
        return "vmess://" + base64.b64encode(json.dumps(d, ensure_ascii=False).encode()).decode()
    return link.split("#")[0] + "#" + up.quote(name)


def write_list(path, lines):
    path.parent.mkdir(parents=True, exist_ok=True)
    text = "\n".join(lines)
    path.write_text(text + ("\n" if lines else ""), encoding="utf-8")
    path.with_name(path.stem + "_b64.txt").write_text(base64.b64encode(text.encode()).decode())


# ---------------------------------------------------------------- حالت ci
def cmd_ci(args):
    srcs = [l.strip() for l in (ROOT / "sources.txt").read_text().splitlines()
            if l.strip() and not l.startswith("#")]
    seen, items = set(), []
    for s in srcs:
        got = fetch(s)
        print(f"{len(got):5d}  {s}")
        for link in got:
            p = parse(link)
            if p and outbound(p):
                k = key_of(p)
                if k not in seen:
                    seen.add(k)
                    p["key"] = k
                    items.append(p)
    print("unique parseable:", len(items))
    random.shuffle(items)
    items = items[:args.max_test]
    results = run_tests(items, args.xray, args.workers)
    good = sorted([(p, ms) for p, (ok, ms) in zip(items, results) if ok], key=lambda x: x[1])
    print("working:", len(good))
    if not good:
        print("0 working configs, keeping previous output")
        return

    countries = lookup_countries([p for p, _ in good])
    ops = load_ops()
    all_lines, per_op, per_cat, universal, meta = [], {o: [] for o in OPERATORS}, {}, [], {}
    for p, ms in good:
        k, cat = p["key"], category(p)
        cc = countries.get(p["addr"], "")
        st = {o: status(ops, o, k) for o in OPERATORS}
        tested = [f"{OPERATORS[o]}{SYM[st[o]]}" for o in OPERATORS if st[o] is not None]
        parts = [flag_of(cc)]
        hint = hint_of(p, cat)
        if hint:
            parts.append(hint)
        name = " · ".join(parts)
        if tested:
            name += f" [{' '.join(tested)}]"
        line = set_name(p["link"], name)
        all_lines.append(line)
        per_cat.setdefault(cat, []).append(line)
        for o in OPERATORS:
            if st[o]:
                per_op[o].append(line)
        if all(st[o] for o in OPERATORS):
            universal.append(line)
        meta[k] = {"name": name, "country": cc, "category": cat, "github_ms": ms, "operators": st}

    write_list(OUT / "all.txt", all_lines)
    write_list(OUT / "universal.txt", universal)
    for o, lines in per_op.items():
        write_list(OUT / f"{o}.txt", lines)
    for c, lines in per_cat.items():
        write_list(OUT / "by_type" / f"{c}.txt", lines)
    (OUT / "report.json").write_text(json.dumps({
        "updated": now().isoformat(timespec="seconds"),
        "tested": len(items), "working_on_github": len(good),
        "per_operator": {o: len(v) for o, v in per_op.items()},
        "per_type": {c: len(v) for c, v in per_cat.items()},
        "configs": meta}, ensure_ascii=False, indent=1))


# ---------------------------------------------------------------- حالت local
def cmd_local(args):
    """تست از روی شبکه‌ی یک اپراتور مشخص (VPN رو خاموش کن!)."""
    ops = load_ops()
    lines = [l.strip() for l in Path(args.input).read_text(encoding="utf-8").splitlines() if l.strip()]
    items = []
    for l in lines:
        p = parse(l)
        if p and outbound(p):
            p["key"] = key_of(p)
            items.append(p)
    items = items[:args.limit] if args.limit else items
    print(f"testing {len(items)} configs on operator={args.operator}")
    results = run_tests(items, args.xray, args.workers)
    t = now().isoformat(timespec="seconds")
    for p, (ok, ms) in zip(items, results):
        ops[args.operator][p["key"]] = {"ok": ok, "ms": ms, "t": t}
    # کلیدهای خیلی قدیمی رو پاک کن
    ops[args.operator] = {k: v for k, v in ops[args.operator].items()
                          if now() - datetime.fromisoformat(v["t"]) < timedelta(days=14)}
    (OPS / f"{args.operator}.json").write_text(json.dumps(ops[args.operator], indent=0))
    print("ok:", sum(1 for ok, _ in results if ok), "/", len(items))
    print("حالا commit و push کن تا خروجی‌ها توی اجرای بعدی آپدیت بشن.")


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("ci")
    c.add_argument("--xray", default="xray")
    c.add_argument("--workers", type=int, default=int(os.environ.get("WORKERS", 24)))
    c.add_argument("--max-test", type=int, default=int(os.environ.get("MAX_TEST", 1500)))
    l = sub.add_parser("local")
    l.add_argument("--operator", required=True, choices=list(OPERATORS))
    l.add_argument("--input", default=str(OUT / "all.txt"))
    l.add_argument("--xray", default="xray")
    l.add_argument("--workers", type=int, default=10)
    l.add_argument("--limit", type=int, default=0)
    args = ap.parse_args()
    {"ci": cmd_ci, "local": cmd_local}[args.cmd](args)


if __name__ == "__main__":
    main()
