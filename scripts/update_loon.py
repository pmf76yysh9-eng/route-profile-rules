"""Build a rules-only Loon subscription from the seven upstream lists."""

import argparse
import ipaddress
import re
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
