"""Which group a name without one may belong to.

Only from the list itself: nothing is asked from anybody, and nothing moves
by itself. No suggestion is better than a weak one, so a name gets one only
if everything that speaks for a group speaks for the same one:

  * the names closest to it under the same domain are all in that group; or
  * it stands between two names of that group, a few lines apart at most.

A host that many services share (googleapis.com, a CDN, a cloud) says nothing
about whose name it is, whatever stands beside it, and gets none.
"""

from __future__ import annotations

import re
from bisect import bisect_left, bisect_right

from .. import i18n
from .domains import (
    MULTI_LABEL_TLDS,
    Entry,
    ParsedFile,
    _undisable,
    normalize,
    parse,
    valid_hostname,
)

# Second-level labels under which a country's registry gives out names.
_REGISTRY = frozenset(("ac", "co", "com", "edu", "go", "gob", "gov", "gv",
                       "id", "ltd", "me", "mil", "ne", "net", "nom", "or",
                       "org", "plc", "sch", "web"))

# Many services use a name under these, or anybody can get one there.
SHARED = frozenset("""
google.com googleapis.com gstatic.com googleusercontent.com googlevideo.com
ggpht.com google-analytics.com googletagmanager.com googlesyndication.com
googleadservices.com doubleclick.net app-measurement.com crashlytics.com
firebaseio.com firebaseapp.com web.app appspot.com run.app gvt1.com gvt2.com
recaptcha.net hcaptcha.com withgoogle.com android.com
apple.com icloud.com mzstatic.com cdn-apple.com apple-dns.net
microsoft.com microsoftonline.com windows.com windows.net live.com
office.com office.net azure.com azure.net azurewebsites.net azureedge.net
azurefd.net msedge.net trafficmanager.net visualstudio.com
msftauth.net msauth.net s-microsoft.com
amazon.com amazonaws.com awsstatic.com cloudfront.net awsglobalaccelerator.com
elasticbeanstalk.com media-amazon.com ssl-images-amazon.com
cloudflare.com cloudflare.net cloudflare-dns.com cloudflareinsights.com
cloudflarestream.com pages.dev workers.dev r2.dev
akamai.net akamaized.net akamaihd.net akamaiedge.net akamaitechnologies.com
akadns.net akstat.io edgekey.net edgesuite.net go-mpulse.net
fastly.net fastly.com fastlylb.net edgecastcdn.net llnwd.net footprint.net
hwcdn.net stackpathdns.com b-cdn.net bunny.net cdn77.org gcdn.co
jsdelivr.net unpkg.com bootstrapcdn.com cdnjs.com jquery.com
alicdn.com aliyun.com aliyuncs.com alibabacloud.com alikunlun.com
myqcloud.com qcloud.com tencentcs.com tencent-cloud.net tencent-cloud.com
hwclouds.com myhuaweicloud.com volces.com bytedance.com byteoversea.com
github.com github.io githubusercontent.com githubassets.com gitlab.io
vercel.app netlify.app herokuapp.com fly.dev onrender.com
digitaloceanspaces.com wasabisys.com backblazeb2.com arvancloud.ir
blogspot.com wordpress.com wp.com gravatar.com
facebook.com facebook.net fbcdn.net fbsbx.com
unity3d.com unity.com unityads.unity3d.com playfab.com playfabapi.com
photonengine.com epicgames.dev gameanalytics.com helpshift.com
adjust.com appsflyer.com appsflyersdk.com branch.io app.link kochava.com
sentry.io bugsnag.com newrelic.com nr-data.net datadoghq.com
segment.io segment.com mixpanel.com amplitude.com onesignal.com
zendesk.com zdassets.com intercom.io intercomcdn.com
stripe.com paypal.com
duckdns.org ngrok.io ngrok.app ngrok-free.app supabase.co sharepoint.com
linodeobjects.com pages.dev workers.dev r2.dev trycloudflare.com
""".split())  # noqa: SIM905 - a list to read
# In the name somebody has registered: exmplcdn.net, some-cloud.com.
_SHARED_LABEL = re.compile("cdn|cloud|akamai|analytics|telemetry")

# How many names without a group may stand between two of the same group.
MOST_BETWEEN = 3
# Under the registered domain itself, one name is no pattern: a publisher has
# all its games there.
LEAST_AT_ROOT = 2


def registered(name: str) -> str:
    """The domain somebody has registered; "" for a public ending."""
    labels = name.split(".")
    ending = 1
    if len(labels) > 1 and (
            ".".join(labels[-2:]) in MULTI_LABEL_TLDS
            or (len(labels[-1]) == 2 and labels[-2] in _REGISTRY)):
        ending = 2
    return ".".join(labels[-ending - 1:]) if len(labels) > ending else ""


def shared(name: str) -> bool:
    """Does it say nothing about whose it is? Also a public ending."""
    root = registered(name)
    if not root or _SHARED_LABEL.search(root.partition(".")[0]):
        return True
    while name:
        if name in SHARED:
            return True
        name = name.partition(".")[2]
    return False


class _Names:
    """The names that have a group, in the order of their ends, so that all
    under one domain stand together."""

    def __init__(self, entries: list[Entry]):
        rows = sorted((_backwards(e.suffix), e.group)
                      for e in entries if e.group)
        self.keys = [k for k, _ in rows]
        self.groups = [g for _, g in rows]

    def under(self, domain: str) -> list[str]:
        """The groups of `domain` itself and of every name under it."""
        key = _backwards(domain)
        return self.groups[bisect_left(self.keys, key):
                           bisect_right(self.keys, (*key, "\uffff"))]


def _backwards(name: str) -> tuple[str, ...]:
    return tuple(reversed(name.split(".")))


def _by_domain(name: str, names: _Names) -> tuple[str, dict | None]:
    """(group, why). Without a group: nothing is there, or with {} names of
    several. Without a why: too few to say it by themselves."""
    root, at = registered(name), name
    while at:
        groups = names.under(at)
        if groups:
            if len(set(groups)) > 1:
                return "", {}
            if at == root and len(groups) < LEAST_AT_ROOT:
                return groups[0], None
            return groups[0], i18n.suggest_domain(at, len(groups))
        if at == root:
            break
        at = at.partition(".")[2]
    return "", None


def _between(pf: ParsedFile) -> dict[str, tuple[str, dict]]:
    """name -> (group, why), for the names that stand between two of one
    group with nothing but names in between."""
    entries = {e.lineno: e for e in (*pf.entries, *pf.disabled)}
    out: dict[str, tuple[str, dict]] = {}
    last: Entry | None = None           # the one with a group above
    waiting: list[Entry] = []           # those without one since then
    for n, raw in enumerate(pf.lines, start=1):
        e = entries.get(n)
        if e is None:
            inner = _undisable(raw)
            code = (raw if inner is None else inner).partition("#")[0]
            if not valid_hostname(normalize(code.strip())):
                last, waiting = None, []    # empty, a note, a marker
            continue                        # else a copy of a name
        if not e.group:
            waiting.append(e)
            continue
        if last and last.group == e.group and len(waiting) <= MOST_BETWEEN:
            why = i18n.suggest_between(last.suffix, e.suffix)
            out.update((w.suffix, (e.group, why)) for w in waiting)
        last, waiting = e, []
    return out


def suggest(pf: ParsedFile) -> dict:
    """{groups: [{group, names: [{suffix, off, why: [...]}]}], without,
    shared}: `without` a group are so many names, of which `shared` belong to
    hosts of many."""
    entries = [*pf.entries, *pf.disabled]
    names, between = _Names(entries), _between(pf)
    off = {e.suffix for e in pf.disabled}
    found: dict[str, list[dict]] = {}
    loose = sorted((e for e in entries if not e.group),
                   key=lambda e: e.suffix)
    common = 0
    for e in loose:
        if shared(e.suffix):
            common += 1
            continue
        group, why = _by_domain(e.suffix, names)
        beside, how = between.get(e.suffix, ("", None))
        if why == {} or (group and beside and group != beside):
            continue                    # they do not agree
        if reasons := [w for w in (why, how) if w]:
            found.setdefault(group or beside, []).append({
                "suffix": e.suffix, "off": e.suffix in off,
                "why": reasons})
    return {"groups": [{"group": g, "names": found[g]}
                       for g in sorted(found)],
            "without": len(loose), "shared": common}


def look(path: str) -> dict:
    """suggest() for the list on the disk, with `error` if it cannot be
    read."""
    pf = parse(path)
    return {**suggest(pf), "error": pf.error}
