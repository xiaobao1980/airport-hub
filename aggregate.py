#!/usr/bin/env python3
"""airport-hub：聚合公开免费节点源 → mihomo 实测转发延迟 → 生成 airport 风格订阅文件。

产出（默认 subs/merged/）：
  tested_within.yaml            全量实测通过节点 + 完整 mihomo 模板（DNS/分流规则）
  tested_within_<协议>.yaml     按 proxy type 拆分的订阅

本地运行：
  pip install -r requirements.txt
  python3 aggregate.py --dry-run          # 只聚合不测活
  python3 aggregate.py --sample 100       # 随机抽 100 个节点走完整测活流程
"""
import argparse
import base64
import json
import os
import random
import re
import shutil
import subprocess
import sys
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor

import requests
import yaml

# ---------- 基础工具 ----------

def b64_decode(s):
    s = s.strip()
    pad = "=" * (-len(s) % 4)
    for fn in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            return fn(s + pad).decode("utf-8", "replace")
        except Exception:
            continue
    return None


def q(params, *keys, default=None):
    """按优先级从 query 参数取第一个存在的值（parse_qs 的值为 list）"""
    for k in keys:
        if k in params and params[k]:
            v = params[k][0] if isinstance(params[k], list) else params[k]
            return v if v not in ("", None) else default
    return default


def split_hostport(rest):
    host, _, port = rest.rpartition(":")
    return host.strip("[]"), (int(port) if port.isdigit() else None)


def net_opts(p, proxy):
    """按 network 类型补齐 ws/grpc/h2 选项与 TLS 参数（vless/vmess/trojan 共用）"""
    network = (q(p, "type") or "tcp").lower()
    sni = q(p, "sni", "peer")
    if sni:
        proxy["servername"] = re.sub(r"^https?://", "", sni).rstrip("/")
    if q(p, "security") == "tls" or q(p, "tls") in ("1", "true", "tls"):
        proxy["tls"] = True
    if q(p, "fp"):
        proxy["client-fingerprint"] = q(p, "fp")
    alpn = q(p, "alpn")
    if alpn:
        proxy["alpn"] = [a for a in alpn.split(",") if a]
    if q(p, "allowInsecure", "insecure") in ("1", "true"):
        proxy["skip-cert-verify"] = True
    if q(p, "flow"):
        proxy["flow"] = q(p, "flow")
    if q(p, "pbk"):  # reality
        proxy["reality-opts"] = {"public-key": q(p, "pbk"), "short-id": q(p, "sid", default="")}
        proxy["tls"] = True
    if network == "ws":
        proxy["network"] = "ws"
        proxy["ws-opts"] = {"path": q(p, "path", default="/")}
        if q(p, "host"):
            proxy["ws-opts"]["headers"] = {"Host": q(p, "host")}
    elif network == "grpc":
        proxy["network"] = "grpc"
        proxy["grpc-opts"] = {"grpc-service-name": q(p, "serviceName", "service-name", default="")}
    elif network in ("http", "h2"):
        proxy["network"] = "h2"
        proxy["h2-opts"] = {"path": q(p, "path", default="/")}
        if q(p, "host"):
            proxy["h2-opts"]["host"] = [q(p, "host")]
    elif network != "tcp":
        return None
    return proxy


# ---------- 链接解析 ----------

def parse_link(line):
    """把一条 ss/vmess/vless/trojan/hysteria/tuic/anytls/socks/http 链接解析为 mihomo proxy dict"""
    if "://" not in line:
        return None
    scheme, rest = line.split("://", 1)
    scheme = scheme.lower()

    if scheme == "vmess":
        raw = b64_decode(rest)
        if not raw:
            return None
        try:
            j = json.loads(raw)
        except json.JSONDecodeError:
            return None
        proxy = {
            "name": (j.get("ps") or "").strip() or f"vmess-{j.get('add')}",
            "type": "vmess", "server": j.get("add"), "port": int(j.get("port", 0)),
            "uuid": j.get("id"), "alterId": int(j.get("aid", 0) or 0),
            "cipher": j.get("scy") or "auto", "udp": True,
        }
        p = urllib.parse.parse_qs(j.get("params", "") or "")
        extra = {k: [str(j[k])] for k in ("net", "tls", "host", "path", "sni", "alpn") if j.get(k)}
        for k, v in extra.items():
            p.setdefault(k, v)
        return net_opts(p, proxy) if p else (proxy if not j.get("net") or j.get("net") == "tcp" else ws_from_json(j, proxy))

    parts = urllib.parse.urlsplit(line)
    host = parts.hostname
    port = parts.port
    if not host or not port:
        return None
    p = urllib.parse.parse_qs(parts.query)
    name = urllib.parse.unquote(parts.fragment) or f"{scheme}-{host}"
    base = {"name": name, "server": host, "port": port}

    if scheme == "ss":
        userinfo, _, hp = rest.rpartition("@")
        hostport = urllib.parse.unquote(hp.split("?", 1)[0])
        h, pt = split_hostport(hostport)
        cred = b64_decode(userinfo) if "%" not in userinfo and ":" not in userinfo else urllib.parse.unquote(userinfo)
        if cred and ":" in cred:
            cipher, password = cred.split(":", 1)
        elif ":" in userinfo:
            cipher, password = userinfo.split(":", 1)
        else:
            return None
        if not pt:
            return None
        return {"name": urllib.parse.unquote(hp.partition("#")[2]) or f"ss-{h}", "type": "ss",
                "server": h, "port": int(pt), "cipher": cipher, "password": password, "udp": True}

    if scheme in ("ssr", "wireguard"):
        return None  # 骨架阶段不支持

    if scheme == "vless":
        proxy = {**base, "type": "vless", "uuid": urllib.parse.unquote(parts.username or ""), "udp": True}
        return net_opts(p, proxy)

    if scheme == "trojan":
        proxy = {**base, "type": "trojan", "password": urllib.parse.unquote(parts.username or ""), "udp": True}
        return net_opts(p, proxy)

    if scheme == "hysteria":
        raw_auth = urllib.parse.unquote(parts.username or "")
        proxy = {**base, "type": "hysteria", "up": q(p, "upmbps", default="100"),
                 "down": q(p, "downmbps", default="100"), "udp": True}
        # mihomo 的 auth 字段要求 base64；非 base64 明文要用 auth-str
        if raw_auth and re.fullmatch(r"[A-Za-z0-9_\-+/=]+", raw_auth) and len(raw_auth) % 4 != 3:
            proxy["auth"] = raw_auth
        else:
            proxy["auth-str"] = raw_auth
        if q(p, "obfsParam"):
            proxy["obfs"] = q(p, "obfs", default="salsa20")
            proxy["obfs-param"] = q(p, "obfsParam")
        if q(p, "insecure") in ("1", "true"):
            proxy["skip-cert-verify"] = True
        if q(p, "sni"):
            proxy["sni"] = q(p, "sni")
        if q(p, "alpn"):
            proxy["alpn"] = [a for a in q(p, "alpn").split(",") if a]
        return proxy

    if scheme == "hysteria2":
        proxy = {**base, "type": "hysteria2", "password": urllib.parse.unquote(parts.username or ""), "udp": True}
        if q(p, "sni"):
            proxy["sni"] = q(p, "sni")
        if q(p, "insecure", "skip-cert-verify") in ("1", "true"):
            proxy["skip-cert-verify"] = True
        if q(p, "obfs"):
            proxy["obfs"] = q(p, "obfs")
            proxy["obfs-password"] = q(p, "obfs-password", "obfsPassword", default="")
        return proxy

    if scheme == "tuic":
        uuid = urllib.parse.unquote(parts.username or "")
        proxy = {**base, "type": "tuic", "uuid": uuid,
                 "password": urllib.parse.unquote(parts.password or uuid), "udp": True}
        for src, dst in (("congestion_control", "congestion-controller"), ("udp_relay_mode", "udp-relay-mode")):
            if q(p, src):
                proxy[dst] = q(p, src)
        if q(p, "alpn"):
            proxy["alpn"] = [a for a in q(p, "alpn").split(",") if a]
        if q(p, "sni"):
            proxy["sni"] = q(p, "sni")
        if q(p, "allow_insecure", "allowInsecure") in ("1", "true"):
            proxy["skip-cert-verify"] = True
        return proxy

    if scheme == "anytls":
        proxy = {**base, "type": "anytls", "password": urllib.parse.unquote(parts.username or ""), "udp": True}
        if q(p, "sni"):
            proxy["sni"] = q(p, "sni")
        if q(p, "allow-insecure", "insecure") in ("1", "true"):
            proxy["skip-cert-verify"] = True
        return proxy

    if scheme in ("socks", "socks5"):
        proxy = {**base, "type": "socks5", "udp": True}
        if parts.username:
            proxy["username"] = urllib.parse.unquote(parts.username)
            proxy["password"] = urllib.parse.unquote(parts.password or "")
        return proxy

    if scheme == "http":
        proxy = {**base, "type": "http"}
        if parts.username:
            proxy["username"] = urllib.parse.unquote(parts.username)
            proxy["password"] = urllib.parse.unquote(parts.password or "")
        return proxy

    return None


def ws_from_json(j, proxy):
    """vmess 的 net/host/path/tls 字段直接来自 JSON"""
    p = urllib.parse.parse_qs("")
    if j.get("net") and j.get("net") != "tcp":
        p["type"] = [j["net"]]
    for k in ("tls", "host", "path", "sni", "alpn"):
        if j.get(k):
            p[k] = [str(j[k])]
    return net_opts(p, proxy)


# ---------- 源抓取与去重 ----------

def fetch_source(url):
    r = requests.get(url, timeout=60, headers={"User-Agent": "clash.meta/1.19.20"})
    r.raise_for_status()
    text = r.text
    stripped = text.strip()
    # base64 订阅
    if "://" not in stripped[:2000]:
        dec = b64_decode(stripped)
        if dec and "://" in dec:
            stripped = dec
    proxies = []
    first = next((l for l in stripped.splitlines()
                  if l.strip() and not l.strip().startswith("#")), "")
    if "://" in first and not first.strip().endswith(":"):
        for line in stripped.splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                pr = parse_link(line)
                if pr:
                    proxies.append(pr)
    else:
        try:
            d = yaml.safe_load(stripped)
            proxies = [x for x in (d.get("proxies") or []) if isinstance(x, dict)]
        except yaml.YAMLError:
            pass
    return proxies


def dedup(proxies):
    seen, out = set(), []
    for x in proxies:
        key = json.dumps({k: v for k, v in sorted(x.items()) if k != "name"},
                         ensure_ascii=False, sort_keys=True, default=str)
        if key in seen:
            continue
        seen.add(key)
        out.append(x)
    # 名称去重（源名称本身可能带 " (2)"，需递增到不冲突为止）
    used = set()
    for x in out:
        n = str(x.get("name") or "node").strip()[:80] or "node"
        if n in used:
            i = 2
            while f"{n} ({i})" in used:
                i += 1
            n = f"{n} ({i})"
        used.add(n)
        x["name"] = n
    return out


# ---------- mihomo 测活 ----------

def test_proxies(cfg, proxies):
    binary = shutil.which(cfg["mihomo"]["binary"]) or cfg["mihomo"]["binary"]
    if not os.path.isabs(binary) and os.path.exists(binary):
        binary = os.path.abspath(binary)
    if not os.path.isabs(binary) and not os.path.exists(binary):
        sys.exit(f"找不到 mihomo 可执行文件: {binary}（CI 由 workflow 下载；本地请先安装或用 --dry-run）")
    rundir = cfg["mihomo"]["rundir"]
    os.makedirs(rundir, exist_ok=True)
    test_cfg = {
        "mixed-port": 17899,
        "external-controller": cfg["mihomo"]["controller"],
        "log-level": "warning",
        "allow-lan": False,
        "unified-delay": True,
        "tcp-concurrent": True,
        "dns": {"enable": False},
        "proxies": proxies,
        "proxy-groups": [{"name": "ALLTEST", "type": "select",
                          "proxies": [p["name"] for p in proxies] + ["DIRECT"]}],
    }
    with open(os.path.join(rundir, "config.yaml"), "w") as f:
        yaml.safe_dump(test_cfg, f, allow_unicode=True, sort_keys=False)
    log = open(os.path.join(rundir, "mihomo.log"), "w")
    proc = subprocess.Popen([binary, "-d", rundir], stdout=log, stderr=log)
    ctrl = f"http://{cfg['mihomo']['controller']}"
    try:
        for _ in range(30):
            try:
                requests.get(f"{ctrl}/version", timeout=2)
                break
            except Exception:
                time.sleep(1)
        else:
            log.close()
            tail = open(os.path.join(rundir, "mihomo.log"), errors="ignore").read()[-800:]
            sys.exit(f"mihomo 控制接口启动超时，日志尾部:\n{tail}")

        t = cfg["test"]

        def probe(x):
            try:
                r = requests.get(
                    f"{ctrl}/proxies/{urllib.parse.quote(x['name'])}/delay",
                    params={"timeout": t["timeout_ms"], "url": t["url"]}, timeout=15)
                return x["name"], r.json().get("delay", 0) if r.status_code == 200 else 0
            except Exception:
                return x["name"], 0

        delays = {}
        with ThreadPoolExecutor(max_workers=t["concurrency"]) as pool:
            for name, d in pool.map(probe, proxies):
                delays[name] = d
        alive = [x for x in proxies if 0 < delays.get(x["name"], 0) <= t["max_delay_ms"]]
        print(f"测活完成：{len(alive)}/{len(proxies)} 个节点 ≤{t['max_delay_ms']}ms")
        return alive
    finally:
        proc.terminate()
        try:
            proc.wait(10)
        except subprocess.TimeoutExpired:
            proc.kill()


# ---------- 输出 ----------

def build_groups(proxies):
    names = [p["name"] for p in proxies]
    probe = {"url": "https://cp.cloudflare.com/generate_204", "lazy": True,
             "interval": 180, "timeout": 3000, "tolerance": 200}
    return [
        {"name": "🚀 节点选择", "type": "select",
         "proxies": ["♻️ 自动选择", "🚑 故障转移", "DIRECT"] + names},
        {"name": "♻️ 自动选择", "type": "url-test", **probe, "proxies": names},
        {"name": "🚑 故障转移", "type": "fallback", **probe, "proxies": names},
        {"name": "🎯 全局直连", "type": "select", "proxies": ["DIRECT", "🚀 节点选择", "♻️ 自动选择", "🚑 故障转移"]},
        {"name": "🐟 漏网之鱼", "type": "select", "proxies": ["🚀 节点选择", "♻️ 自动选择", "🚑 故障转移", "DIRECT"]},
    ]


def write_output(template_text, proxies, path, header):
    d = yaml.safe_load(template_text)
    d["proxy-groups"] = build_groups(proxies)
    d["proxies"] = proxies
    body = yaml.safe_dump(d, allow_unicode=True, sort_keys=False, default_flow_style=False)
    with open(path, "w") as f:
        f.write(header + body)


def main():
    ap = argparse.ArgumentParser(description="聚合公开源并用 mihomo 实测生成订阅")
    ap.add_argument("--config", default="config.yaml")
    ap.add_argument("--dry-run", action="store_true", help="跳过测活，输出全部去重节点")
    ap.add_argument("--sample", type=int, default=0, help="随机抽样 N 个节点（0=全量）")
    args = ap.parse_args()

    cfg = yaml.safe_load(open(args.config))
    template_text = open(cfg["output"]["template"]).read()

    all_proxies = []
    for s in cfg["sources"]:
        try:
            got = fetch_source(s["url"])
            print(f"源 {s['name']}: {len(got)} 个节点")
            all_proxies.extend(got)
        except Exception as e:
            print(f"源 {s['name']} 抓取失败: {e}")
    proxies = dedup(all_proxies)
    print(f"去重后共 {len(proxies)} 个节点")
    if not proxies:
        sys.exit("没有解析到任何节点")

    if args.sample > 0:
        random.seed(42)
        proxies = random.sample(proxies, min(args.sample, len(proxies)))
        print(f"抽样 {len(proxies)} 个节点")

    survivors = proxies if args.dry_run else test_proxies(cfg, proxies)
    if not survivors:
        sys.exit("没有节点通过测活")

    outdir = cfg["output"]["dir"]
    os.makedirs(outdir, exist_ok=True)
    stamp = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())
    mark = "（未经测活，仅去重）" if args.dry_run else ""
    header = f"# airport-hub 自动生成 | {stamp} | {len(survivors)} 个节点{mark}\n"
    prefix = cfg["output"]["prefix"]
    write_output(template_text, survivors, os.path.join(outdir, f"{prefix}.yaml"), header)
    by_type = {}
    for x in survivors:
        by_type.setdefault(x.get("type", "unknown"), []).append(x)
    for t, lst in sorted(by_type.items()):
        write_output(template_text, lst, os.path.join(outdir, f"{prefix}_{t}.yaml"), header)
    print("已写出:", ", ".join([f"{prefix}.yaml"] + [f"{prefix}_{t}.yaml({len(l)})" for t, l in sorted(by_type.items())]))


if __name__ == "__main__":
    main()
