"""Build a rules-only Loon subscription from the seven upstream lists."""

import argparse
import ipaddress
import re
import socket
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from urllib.request import Request, urlopen

OUTPUT = Path(__file__).resolve().parents[1] / "Loon.list"
INTERVAL = timedelta(days=8)
MISHA = "https://raw.githubusercontent.com/misha-tgshv/shadowrocket-configuration-file/main/rules"
APPS = "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Shadowrocket"
NETWORKS = "https://github.com/toneywhitez/zkeen_rules/releases/latest/download"
# Reject empty or truncated upstream files before replacing a working list.
SOURCES = (
    (f"{MISHA}/domains_community.list", 80),
    (f"{MISHA}/domain_ips.list", 100),
    (f"{APPS}/Telegram/Telegram.list", 20),
    (f"{APPS}/Discord/Discord.list", 12),
    (f"{APPS}/Whatsapp/Whatsapp.list", 8),
    (f"{NETWORKS}/telegram_ips.list", 8),
    (f"{NETWORKS}/meta_ips.list", 40),
)
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")

# Keep unrelated hosts (including bank chat gateways) on the default route.
REPLACEMENTS = {
    "DOMAIN-KEYWORD,threads": ("DOMAIN-SUFFIX,threads.com", "DOMAIN-SUFFIX,threads.net"),
    "DOMAIN-KEYWORD,4pda": ("DOMAIN-SUFFIX,4pda.to",),
    "DOMAIN-SUFFIX,cloudflare.com": ("DOMAIN,challenges.cloudflare.com",),
}
DIRECT_SUFFIXES = (
    "ru", "su", "xn--p1ai", "xn--p1acf",
    "ipinfo.io", "browserleaks.com", "maxmind.com", "speedtest.net", "cloudflare.com",
)
CHECK_HOSTS = (
    "seasonvar.ru", "novayagazeta.ru", "grani.ru", "speedtest.net", "www.speedtest.net",
    "ipinfo.io", "api.ipinfo.io", "browserleaks.com", "maxmind.com", "www.maxmind.com",
    "cloudflare.com", "www.cloudflare.com", "speed.cloudflare.com",
)
EXCLUDED_NETWORKS = {
    # Known answers can differ from DNS at the build location.
    "178.210.92.164/32", "104.20.18.89/32", "172.66.154.69/32",
    "91.198.166.23/32", "89.124.99.46/32", "185.154.14.179/32",
    "46.30.41.42/32", "195.63.143.40/32",
    "151.101.130.219/32", "151.101.194.219/32", "151.101.2.219/32", "151.101.66.219/32",
    # Keep the more specific Telegram networks from the other feed.
    "91.108.0.0/16",
}


def host_networks(host):
    try:
        answers = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except socket.gaierror:
        print(f"DNS unavailable for {host}, retaining known exclusions")
        return set()
    return {str(ipaddress.ip_network(answer[4][0])) for answer in answers}


def routing_rules(rules, excluded):
    for rule in rules:
        for candidate in REPLACEMENTS.get(rule, (rule,)):
            kind, value, *_ = candidate.split(",")
            if kind in {"DOMAIN", "DOMAIN-SUFFIX"} and candidate != "DOMAIN,challenges.cloudflare.com":
                if any(value == suffix or value.endswith("." + suffix) for suffix in DIRECT_SUFFIXES):
                    continue
            if kind in {"IP-CIDR", "IP-CIDR6"} and value in excluded:
                continue
            yield candidate


def normalize(line):
    fields = [part.strip() for part in line.split(",")]
    if len(fields) == 1:
        kind, value = "IP-CIDR", fields[0]
    elif len(fields) == 2 or (len(fields) == 3 and fields[2] == "no-resolve"):
        kind, value = fields[:2]
    else:
        raise ValueError("Unexpected rule fields")

    if kind in {"IP-CIDR", "IP-CIDR6"}:
        net = ipaddress.ip_network(value)
        # The upstream DNS-derived list can include loopback sinkhole answers.
        if net.is_loopback:
            return None
        if not net.is_global or net.is_multicast or net.prefixlen < (8 if net.version == 4 else 16):
            raise ValueError("Unexpected network")
        kind = "IP-CIDR" if net.version == 4 else "IP-CIDR6"
        return f"{kind},{net},no-resolve"
    if kind == "IP-ASN" and re.fullmatch(r"[1-9][0-9]{0,9}", value) and int(value) < 2**32:
        return f"IP-ASN,{value},no-resolve"
    if kind in {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD"}:
        host = value.rstrip(".").encode("idna").decode("ascii").lower()
        if kind != "DOMAIN-KEYWORD" and "." not in host:
            raise ValueError("Top-level domain")
        if len(host) <= 253 and all(LABEL.fullmatch(part) for part in host.split(".")):
            return f"{kind},{host}"
    raise ValueError("Unsupported rule")


def fetch(source):
    url, minimum = source
    request = Request(url, headers={"User-Agent": "route-profile-rules"})
    with urlopen(request, timeout=35) as response:
        data = response.read(2_000_001)
        if response.status != 200 or len(data) > 2_000_000:
            raise ValueError(f"Invalid response for {url}")
    rules = {}
    for number, raw in enumerate(data.decode("utf-8-sig").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith(("#", ";", "//")):
            continue
        try:
            rule = normalize(line)
            if rule is not None:
                rules[rule] = None
        except ValueError as error:
            raise ValueError(f"Invalid rule in {url} at line {number}") from error
    if not minimum <= len(rules) <= 5000:
        raise ValueError(f"Unexpected rule count for {url}: {len(rules)}")
    return rules


def build():
    combined = {}
    with ThreadPoolExecutor(max_workers=4) as pool:
        for rules in pool.map(fetch, SOURCES):
            combined.update(rules)
        excluded = EXCLUDED_NETWORKS.union(*pool.map(host_networks, CHECK_HOSTS))
    combined = dict.fromkeys(routing_rules(combined, excluded))
    if not 300 <= len(combined) <= 10000:
        raise ValueError("Unexpected combined list size")
    return list(combined)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--force", action="store_true", help="Refresh before the next due date")
    args = parser.parse_args()
    today = datetime.now(timezone.utc).date()
    if OUTPUT.exists() and not args.force:
        first = OUTPUT.read_text(encoding="utf-8").splitlines()[0]
        last = date.fromisoformat(first.removeprefix("# Updated UTC "))
        if today < last + INTERVAL:
            print(f"Next refresh: {last + INTERVAL}")
            return

    rules = build()
    content = f"# Updated UTC {today}\n" + "\n".join(rules) + "\n"
    staged = OUTPUT.with_suffix(".tmp")
    staged.write_text(content, encoding="utf-8", newline="\n")
    staged.replace(OUTPUT)
    print(f"Published {len(rules)} rules. Next refresh: {today + INTERVAL}")


if __name__ == "__main__":
    main()
