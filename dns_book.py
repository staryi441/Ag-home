#!/usr/bin/env python3
"""Builds dns-book.txt: AdGuard Home rules that pin domains blocked in Russia
to real IPs resolved through foreign DoH. Subscribe AdGuard Home to the raw file.
Source list: itdoginfo/allow-domains (Russia/inside-raw.lst). Add your own
domains, one per line, to extra.txt (optional)."""
import ipaddress, json, os, sys, urllib.parse, urllib.request
from concurrent.futures import ThreadPoolExecutor

SOURCE = "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Russia/inside-raw.lst"
OUT = "dns-book.txt"
EXTRA = "extra.txt"
DOH = ["https://cloudflare-dns.com/dns-query", "https://dns.google/resolve"]
TYPES = {"A": 1, "AAAA": 28}


def http_get(url, headers=None):
    req = urllib.request.Request(url, headers=headers or {})
    with urllib.request.urlopen(req, timeout=10) as r:
        return r.read().decode()


def load_domains():
    names = set()
    text = http_get(SOURCE)
    if os.path.exists(EXTRA):
        text += "\n" + open(EXTRA, encoding="utf-8").read()
    for line in text.splitlines():
        d = line.strip().lower()
        if not d or d.startswith(("#", "!", ".")):  # skip comments and bare TLDs like ".ua"
            continue
        if "." in d and " " not in d and "/" not in d:
            names.add(d)
    return sorted(names)


def query(domain, rtype):
    for base in DOH:
        url = base + "?" + urllib.parse.urlencode({"name": domain, "type": rtype})
        try:
            data = json.loads(http_get(url, {"accept": "application/dns-json"}))
        except Exception:
            continue
        ips = []
        for a in data.get("Answer", []):
            if a.get("type") != TYPES[rtype]:
                continue
            try:
                ip = ipaddress.ip_address(a["data"])
            except ValueError:
                continue
            if ip.is_private or ip.is_loopback or ip.is_unspecified or ip.is_link_local:
                continue
            ips.append(str(ip))
        return ips
    return []


def resolve(domain):
    return domain, query(domain, "A"), query(domain, "AAAA")


def previous_count():
    try:
        return sum(1 for l in open(OUT, encoding="utf-8") if l.startswith("|"))
    except OSError:
        return 0


def main():
    domains = load_domains()
    print(f"{len(domains)} domains", file=sys.stderr)
    with ThreadPoolExecutor(max_workers=32) as ex:
        results = list(ex.map(resolve, domains))
    lines, resolved = [], 0
    for d, v4, v6 in results:
        if not (v4 or v6):
            continue
        resolved += 1
        for ip in v4 + v6:
            # |domain^ matches only this exact name, not its subdomains
            lines.append(f"|{d}^$dnsrewrite={ip}")
    old = previous_count()
    if old and len(lines) < old * 0.5:
        sys.exit(f"only {len(lines)} rules vs {old} before, keeping old file")
    with open(OUT, "w", encoding="utf-8") as f:
        f.write("! Title: RU blocked domains pinned to foreign-resolved IPs\n")
        f.write(f"! Domains: {resolved} of {len(domains)} resolved\n")
        f.write("\n".join(lines) + "\n")
    print(f"{resolved}/{len(domains)} domains, {len(lines)} rules", file=sys.stderr)


if __name__ == "__main__":
    main()
