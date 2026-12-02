#!/usr/bin/env python3
"""Refresh the selected profile's IP rules from the service providers."""
import json
from html.parser import HTMLParser
from ipaddress import ip_network
from pathlib import Path
from urllib.request import Request, urlopen


TELEGRAM_URL = "https://core.telegram.org/resources/cidr.txt"
MEET_URL = (
    "https://knowledge.workspace.google.com/admin/meet/"
    "prepare-your-network-for-meet-meetings-and-live-streams?hl=en"
)
VOICE_URL = "https://openai.com/chatgpt-voice.json"
PROFILE = Path(__file__).resolve().parents[1] / "selected-services.conf"
START = "# BEGIN GENERATED SERVICE IP RANGES\n"
END = "# END GENERATED SERVICE IP RANGES\n"
VOICE_START = "# BEGIN GENERATED CHATGPT VOICE IP RANGES\n"
VOICE_END = "# END GENERATED CHATGPT VOICE IP RANGES\n"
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


def validate(entries, source, *, require_dual_stack=True):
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
    if not networks:
        raise ValueError(f"{source}: expected at least one public range")
    if require_dual_stack and {network.version for network in networks} != {4, 6}:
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

    blocks = []
    for name, url, networks in (("Telegram", TELEGRAM_URL, telegram), ("Google Meet", MEET_URL, meet)):
        rules = "".join(f"IP-CIDR,{network},PROXY,no-resolve\n" for network in networks)
        blocks.append(f"# {name}: {url}\n{rules}")
    replace_generated_block(profile, START, END, "\n".join(blocks))
    print(f"{len(telegram)} Telegram and {len(meet)} Google Meet ranges validated")


def update_chatgpt_voice(profile, voice_text):
    feed = json.loads(voice_text)
    prefixes = feed.get("prefixes") if isinstance(feed, dict) else None
    if not isinstance(prefixes, list):
        raise ValueError("ChatGPT Voice: expected a list of prefixes")
    families = {"ipv4Prefix": 4, "ipv6Prefix": 6}
    entries = []
    for prefix in prefixes:
        if not isinstance(prefix, dict) or len(prefix) != 1:
            raise ValueError("ChatGPT Voice: invalid prefix entry")
        field, value = next(iter(prefix.items()))
        if field not in families or not isinstance(value, str):
            raise ValueError("ChatGPT Voice: invalid address family or prefix")
        entries.append((value, families[field]))

    networks = validate(entries, "ChatGPT Voice", require_dual_stack=False)
    lines = [f"# ChatGPT Voice: {VOICE_URL}\n"]
    for network in networks:
        rule_type = "IP-CIDR6" if network.version == 6 else "IP-CIDR"
        lines.append(f"{rule_type},{network},PROXY,no-resolve\n")
    replace_generated_block(profile, VOICE_START, VOICE_END, "".join(lines))
    print(f"{len(networks)} ChatGPT Voice ranges validated")


def replace_generated_block(profile, start, end, block):
    original = profile.read_text(encoding="utf-8")
    if original.count(start) != 1 or original.count(end) != 1:
        raise ValueError(f"The profile must contain one block for {start.strip()}")
    before, _, block_and_tail = original.partition(start)
    _, separator, after = block_and_tail.partition(end)
    if not separator:
        raise ValueError("The generated IP rules markers are out of order")
    updated = before + start + block + end + after
    if updated != original:
        temporary = profile.with_suffix(".conf.tmp")
        temporary.write_text(updated, encoding="utf-8", newline="\n")
        temporary.replace(profile)


if __name__ == "__main__":
    update_profile(PROFILE, read_source(TELEGRAM_URL), read_source(MEET_URL))
    try:
        update_chatgpt_voice(PROFILE, read_source(VOICE_URL))
    except (OSError, ValueError) as error:
        print(f"::warning::ChatGPT Voice IP rules were retained: {error}")
