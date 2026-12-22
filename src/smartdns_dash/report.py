"""`smartdns-dashboard report`: which hostnames, allow-list entries, games and
groups carried the traffic over the last N days.

Read-only. Opens the history database in read-only mode and never touches the
service, so it is safe to run at any time.

"connections" are TCP connections through sniproxy - not HTTP requests and not
DNS queries. Read them next to volume: a game can open one connection and move
gigabytes over it. Client addresses change, so none of this is an accounting
source.
"""

from __future__ import annotations

import os
import sqlite3
import sys
import time

from . import i18n
from .sources import domains as dom

# Name-based heuristic, independent of @group markers so it works before any
# groups exist. First match wins: specific rules come before generic ones.
# A pattern ending in "." is a label prefix (ocsp.), anything else a suffix.
VENDORS: list[tuple[str, tuple[str, ...]]] = [
    ("Epic Games / Fortnite", ("epicgames.com", "epicgames.dev",
                               "unrealengine.com", "fortnite.com",
                               "egdownload.fastly-edge.com",
                               "epicgames-download1.akamaized.net")),
    ("Steam", ("steampowered.com", "steamcommunity.com", "steamstatic.com",
               "steamcontent.com", "steamserver.net", "valvesoftware.com",
               "valve.net", "steamusercontent.com", "dota2.com")),
    ("EA", ("ea.com", "origin.com", "tnt-ea.com", "eaassets-a.akamaihd.net")),
    ("Ubisoft", ("ubi.com", "ubisoft.com", "ubisoftconnect.com", "uplay.com")),
    ("PlayStation", ("playstation.net", "playstation.com",
                     "sonyentertainmentnetwork.com", "psn.com")),
    ("Xbox", ("xboxlive.com", "xbox.com", "xboxab.com", "gamepass.com")),
    ("Call of Duty Mobile / Tencent", ("codmwest.com", "msdkfaas.com",
                                       "igamecj.com", "gcloud.qq.com",
                                       "tencent.com", "qq.com")),
    ("Activision / Battle.net", ("activision.com", "callofduty.com",
                                 "battle.net", "blizzard.com", "blzstatic.cn",
                                 "demonware.net")),
    ("Riot Games", ("riotgames.com", "leagueoflegends.com", "riotcdn.net")),
    ("Supercell", ("supercell.com", "clashofclans.com", "clashroyale.com",
                   "brawlstars.com", "supercell.net")),
    ("Roblox", ("roblox.com", "rbxcdn.com")),
    ("Nintendo", ("nintendo.net", "nintendo.com")),
    ("Microsoft Store", ("displaycatalog.mp.microsoft.com",
                         "commerce.microsoft.com",
                         "storeedgefd.dsx.mp.microsoft.com")),
    ("Windows Update / Delivery Optimization",
     ("windowsupdate.com", "update.microsoft.com", "dsp.mp.microsoft.com",
      "delivery.mp.microsoft.com")),
    ("Microsoft telemetry", ("data.microsoft.com", "telemetry.microsoft.com")),
    ("Microsoft account / Office / Skype", ("live.com", "office.com",
                                            "office.net", "skype.com",
                                            "microsoftonline.com",
                                            "msauth.net")),
    ("Certificate checks (OCSP/CRL)", ("ocsp.", "crl.", "digicert.com",
                                       "letsencrypt.org", "globalsign.com",
                                       "sectigo.com", "pki.goog")),
    ("Microsoft, other", ("microsoft.com", "msn.com", "bing.com",
                          "azureedge.net", "windows.com",
                          "msftconnecttest.com")),
    ("Twitch", ("ttvnw.net", "twitch.tv", "jtvnw.net")),
    ("Google", ("googleapis.com", "google.com", "gstatic.com",
                "googleusercontent.com", "gvt1.com", "youtube.com")),
]

NO_SNI = "(none)"


def vendor(host: str) -> str:
    if host == NO_SNI:
        return "(no SNI - unroutable)"
    for label, patterns in VENDORS:
        for p in patterns:
            if p.endswith("."):
                if host.startswith(p) or ("." + p) in host:
                    return label
            elif host == p or host.endswith("." + p):
                return label
    return "other"


def _fold(acc: dict, key: str, conns: int, problems: int, volume: int,
          host: str) -> None:
    a = acc.setdefault(key, [0, 0, 0, set()])
    a[0] += conns
    a[1] += problems
    a[2] += volume
    a[3].add(host)


def _rows(acc: dict) -> list[dict]:
    return sorted(({"label": k, "conns": v[0], "problems": v[1],
                    "bytes": v[2], "hosts": len(v[3])}
                   for k, v in acc.items()), key=lambda r: -r["bytes"])


def collect(history_path: str, domains_path: str, days: float = 14,
            now: float | None = None) -> dict:
    """Aggregate the history into the report's tables. Pure data, no output."""
    if not os.path.exists(history_path):
        raise FileNotFoundError(f"no history database at {history_path}")
    now = time.time() if now is None else now
    since = int(now - days * 86400)
    db = sqlite3.connect(f"file:{history_path}?mode=ro", uri=True)
    try:
        hosts = db.execute(
            "SELECT sni, SUM(conns), SUM(problems), "
            "SUM(from_origin + to_origin), MAX(bucket) "
            "FROM sni_traffic WHERE bucket >= ? GROUP BY sni",
            (since,)).fetchall()
        first = db.execute("SELECT MIN(bucket) FROM sni_traffic").fetchone()[0]
    finally:
        db.close()

    pf = dom.parse(domains_path)
    # Without the list nothing can be matched against it: that is said, and
    # no hostname is called unmatched.
    list_error = pf.error
    group_of = {e.suffix: e.group for e in pf.entries}
    entries: dict = {}
    vendors: dict = {}
    groups: dict = {}
    unmatched = []
    host_rows = []
    for sni, conns, problems, volume, last in hosts:
        host_rows.append({"label": sni, "conns": conns, "problems": problems,
                          "bytes": volume, "last_seen": last})
        _fold(vendors, vendor(sni), conns, problems, volume, sni)
        if list_error:
            continue
        suffix = dom.match_suffix(sni, pf) if sni != NO_SNI else None
        if suffix is None:
            unmatched.append(host_rows[-1])
            continue
        _fold(entries, suffix, conns, problems, volume, sni)
        _fold(groups, group_of.get(suffix) or "(no group)",
              conns, problems, volume, sni)

    covered = (now - first) / 86400 if first else 0.0
    return {
        "days": days,
        "covered_days": min(covered, days),
        "total_conns": sum(r["conns"] for r in host_rows),
        "total_bytes": sum(r["bytes"] for r in host_rows),
        "hosts": host_rows,
        "entries": _rows(entries),
        "vendors": _rows(vendors),
        "groups": _rows(groups) if any(group_of.values()) else [],
        "unmatched": sorted(unmatched, key=lambda r: -r["bytes"]),
        "list_error": list_error,
    }


def _vol(b: int) -> str:
    """KB, MB and GB of 1024, as the dashboard writes them."""
    return i18n.size(b)["en"]


def render(data: dict, top: int = 30) -> str:
    total = data["total_bytes"]
    out: list[str] = []

    def table(title, rows, label, with_hosts=True, limit=top):
        out.append(f"\n== {title} ==")
        out.append(f"{'connections':>12} {'failed':>8} {'volume':>11} "
                   f"{'share':>6}" + (f" {'hosts':>6}" if with_hosts else "")
                   + f"  {label}")
        for r in rows[:limit]:
            share = f"{100 * r['bytes'] / total:5.1f}%" if total else "   - "
            out.append(f"{r['conns']:>12,} {r['problems']:>8,} "
                       f"{_vol(r['bytes']):>11} {share:>6}"
                       + (f" {r['hosts']:>6,}" if with_hosts else "")
                       + f"  {r['label']}")

    out.append(f"window: last {data['days']:g} days  (history covers "
               f"{data['covered_days']:.1f} days)")
    out.append(f"total : {data['total_conns']:,} connections, "
               f"{_vol(total)}, {len(data['hosts']):,} distinct hostnames")
    table("games and vendors (name-based heuristic)", data["vendors"],
          "vendor", limit=len(data["vendors"]))
    table("hostnames, by connections",
          sorted(data["hosts"], key=lambda r: -r["conns"]), "hostname",
          with_hosts=False)
    table("hostnames, by volume",
          sorted(data["hosts"], key=lambda r: -r["bytes"]), "hostname",
          with_hosts=False, limit=min(top, 15))
    if data.get("list_error"):
        out.append(f"\n== allow-list ==\nthe allow-list cannot be read "
                   f"({data['list_error']}): which entry carries the traffic, "
                   "and which hostnames it does not match, are left out")
    else:
        table("allow-list entries (which line in domains.txt carries the "
              "traffic)", data["entries"], "entry")
    if data["groups"]:
        table("@group markers", data["groups"], "group")
    if data["unmatched"]:
        table("hostnames NOT matched by the current allow-list",
              data["unmatched"], "hostname", with_hosts=False)
        out.append("   last seen:")
        for r in sorted(data["unmatched"], key=lambda r: -r["last_seen"])[:top]:
            out.append("     " + time.strftime(
                "%Y-%m-%d %H:%M", time.localtime(r["last_seen"]))
                + "  " + r["label"])
    out.append("\nconnections are sniproxy TCP connections, not requests. "
               "Client IPs change: this is not an accounting source.")
    return "\n".join(out)


def run(cfg, days: float = 14, show_all: bool = False) -> int:
    try:
        data = collect(cfg.history_path, cfg.domains, days)
    except (FileNotFoundError, sqlite3.Error) as exc:
        print(f"cannot read history: {exc}")
        return 1
    if not data["hosts"]:
        # Nothing went through the proxy then: an answer, not a failure.
        print(f"no proxied connection recorded in the last {days:g} days "
              f"(the history covers {data['covered_days']:.1f} days)")
        return 0
    print(render(data, top=10_000 if show_all else 30))
    if data.get("list_error"):
        print(f"\nnote: the allow-list cannot be read: {data['list_error']}",
              file=sys.stderr)
    return 0
