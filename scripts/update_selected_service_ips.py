#!/usr/bin/env python3
"""Refresh the selected profile's IP rules from Telegram and Google Meet."""
from html.parser import HTMLParser
from ipaddress import ip_network
from pathlib import Path
from urllib.request import Request, urlopen


TELEGRAM_URL = "https://core.telegram.org/resources/cidr.txt"
MEET_URL = (
    "https://knowledge.workspace.google.com/admin/meet/"
    "prepare-your-network-for-meet-meetings-and-live-streams?hl=en"
)
PROFILE = Path(__file__).resolve().parents[1] / "selected-services.conf"
START = "# BEGIN GENERATED SERVICE IP RANGES\n"
END = "# END GENERATED SERVICE IP RANGES\n"
HEADINGS = ("h1", "h2", "h3", "h4", "h5", "h6")


class MeetRanges(HTMLParser):
    def __init__(self):
        super().__init__()
        self.heading = None
        self.in_media_section = False
        self.items = []
        self.entries = []

    def handle_starttag(self, tag, attrs):
        if tag in HEADINGS:
            self.heading = []
        if self.in_media_section and tag == "li":
            self.items.append([])

    def handle_data(self, data):
        if self.heading is not None:
            self.heading.append(data)
        if self.items:
            self.items[-1].append(data)

    def handle_endtag(self, tag):
        if tag in HEADINGS and self.heading is not None:
            title = " ".join("".join(self.heading).split()).casefold()
            self.in_media_section = title.startswith(
                "step 3: allow access to google ip address ranges"
            )
            self.heading = None
        if tag == "li" and self.items:
            family, _, ranges = "".join(self.items.pop()).strip().partition(":")
            if family in ("IPv4", "IPv6"):
                self.entries.extend(
                    (prefix.strip(), int(family[-1])) for prefix in ranges.split(",")
                )


def read_source(url):
    request = Request(url, headers={"User-Agent": "route-profile-rules"})
    with urlopen(request, timeout=30) as response:
        return response.read().decode("utf-8")


def validate(entries, source):
    networks = []
    for prefix, version in entries:
        if "/" not in prefix:
            raise ValueError(f"{source}: missing CIDR prefix in {prefix!r}")
        network = ip_network(prefix)
        if version and network.version != version:
            raise ValueError(f"{source}: wrong address family for {prefix}")
        if not network.is_global or network.is_multicast:
            raise ValueError(f"{source}: unexpected non-public range {prefix}")
        networks.append(network)
    if {network.version for network in networks} != {4, 6}:
        raise ValueError(f"{source}: expected public IPv4 and IPv6 ranges")
    return sorted(set(networks), key=lambda net: (net.version, net.network_address, net.prefixlen))


def update_profile(profile, telegram_text, meet_html):
    telegram = validate(
        ((line.strip(), None) for line in telegram_text.splitlines() if line.strip()),
        "Telegram",
    )
    parser = MeetRanges()
    parser.feed(meet_html)
    parser.close()
    meet = validate(parser.entries, "Google Meet")

    original = profile.read_text(encoding="utf-8")
    if original.count(START) != 1 or original.count(END) != 1:
        raise ValueError("The profile must contain one generated IP rules block")
    before, _, block_and_tail = original.partition(START)
    _, separator, after = block_and_tail.partition(END)
    if not separator:
        raise ValueError("The generated IP rules markers are out of order")

    blocks = []
    for name, url, networks in (("Telegram", TELEGRAM_URL, telegram), ("Google Meet", MEET_URL, meet)):
        rules = "".join(f"IP-CIDR,{network},PROXY,no-resolve\n" for network in networks)
        blocks.append(f"# {name}: {url}\n{rules}")
    updated = before + START + "\n".join(blocks) + END + after
    if updated != original:
        temporary = profile.with_suffix(".conf.tmp")
        temporary.write_text(updated, encoding="utf-8", newline="\n")
        temporary.replace(profile)
    print(f"{len(telegram)} Telegram and {len(meet)} Google Meet ranges validated")


if __name__ == "__main__":
    update_profile(PROFILE, read_source(TELEGRAM_URL), read_source(MEET_URL))
