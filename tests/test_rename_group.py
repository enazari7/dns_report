"""Another name for a group, in every marker of it; and two made one."""

from __future__ import annotations

import os

import pytest

from smartdns_dash import i18n
from smartdns_dash.sources import domains as dom

OFF = "# DISABLED via dashboard 2026-01-02 03:04:05 - why | "
LONG = "x" * 40
LIST = f"""# about @group sky and others
# @group sky
a.example
a.example
b.example   # note @group Two
{OFF}c.example
{OFF}#d.example  # hers @group sky
# @endgroup

e.example  # @group SKY
{OFF}f.example  # voice @group sky
g.example  # @group sky-high
not a name  # @group sky
#h.example  # @group sky
#   @group   Sky
i.example\t#\t@group two
# @endgroup
# @group two
{OFF}j.example
# @endgroup
k.example
"""


def plan(d, old, new, text=LIST):
    d.domains.write_bytes(text.encode())
    return dom.build_rename_plan(str(d.domains), old, new)


def groups(text: str) -> dict[str, str]:
    pf = dom.parse_bytes(text.encode())
    return {e.suffix: e.group for e in (*pf.entries, *pf.disabled)}


def test_every_marker_of_the_group_and_nothing_else(deployment):
    p = plan(deployment, "sky", "Blue Sky")
    assert p.ok, p.blockers
    assert (p.action, p.target, p.names_same) == (
        "group-rename", "blue-sky", True)
    want = LIST
    for a, b in (("# @group sky\na.ex", "# @group blue-sky\na.ex"),
                 ("e.example  # @group SKY", "e.example  # @group blue-sky"),
                 ("# voice @group sky", "# voice @group blue-sky"),
                 ("not a name  # @group sky", "not a name  # @group blue-sky"),
                 ("#   @group   Sky\n", "#   @group   blue-sky\n")):
        assert want.count(a) == 1, a
        want = want.replace(a, b)
    assert p.rendered == want
    was, now = groups(LIST), groups(p.rendered)
    assert now == {n: "blue-sky" if g == "sky" else g for n, g in was.items()}
    said = " ".join(m["en"] for m in p.notes)
    assert "2 names on and 2 switched off" in said
    assert "comment lines of your own mention" in said
    assert p.warnings == [] and p.about == "group sky renamed to blue-sky"


def test_a_note_after_the_marker_stays(deployment):
    text = "a.example # @group codm - was @group sky before\nb.example # @group sky\n"
    p = plan(deployment, "sky", "new", text)
    assert p.ok and p.rendered == text.replace("b.example # @group sky", "b.example # @group new")


def test_a_name_that_is_there_makes_one_group_and_says_so(deployment):
    p = plan(deployment, "sky", "two")
    assert p.ok, p.blockers
    said = p.warnings[0]["en"]
    assert "ONE group of two" in said
    assert "'sky' has 2 names on and 2 switched off" in said
    assert "'two' has 2 names on and 1 switched off" in said
    assert "all 7 are in 'two'" in said
    assert p.about == "group sky merged into two"
    now = groups(p.rendered)
    assert "sky" not in now.values()
    assert sum(g == "two" for g in now.values()) == 7


@pytest.mark.parametrize("old,new,why", [
    ("sky", "SKY", i18n.rename_same("sky")),
    ("sky", "  ", i18n.RENAME_NO_NAME),
    ("sky", "a|b", i18n.bad_group_name("a|b")),
    ("sky", LONG + "x", i18n.bad_group_name(LONG + "x")),
    ("", "x", i18n.no_group_named()),
    ("gone", "x", i18n.group_not_found("gone", ["sky", "sky-high", "two"])),
])
def test_what_is_refused(deployment, old, new, why):
    p = plan(deployment, old, new)
    assert (p.ok, p.blockers, p.rendered) == (False, [why], "")


def test_names_of_40_letters_bytes_and_line_ends_stay(deployment):
    text = (f"a.example # @group {LONG}yz\r\n"
            f"b.example # caf\u00e9 @group {LONG}\r\nc.example")
    raw = text.encode("latin-1")
    deployment.domains.write_bytes(raw)
    p = dom.build_rename_plan(str(deployment.domains), LONG, "short")
    assert p.ok, p.blockers
    # 40 letters of a name are read, so the first line is of this group too.
    assert dom.to_bytes(p.rendered) == (
        raw.replace(LONG.encode() + b"yz", b"short")
        .replace(LONG.encode(), b"short"))
    p = dom.build_rename_plan(str(deployment.domains), LONG, "y" * 40)
    assert p.ok and p.rendered.count("y" * 40) == 2


def test_through_the_page_nothing_restarts_and_it_is_in_the_log(
        client, deployment, monkeypatch):
    client.app.state.dash.cfg.restart = ["sniproxy", "dnsdist"]
    ran = []
    monkeypatch.setattr(dom, "_run", lambda cmd, t: ran.append(cmd) or (0, ""))
    deployment.domains.write_text(LIST)
    os.utime(deployment.domains, (1000, 1000))

    def post(path, **body):
        return client.post(path, headers=client.h, json=body)
    p = post("/api/domains/preview", action="group-rename", domain="sky",
             group="two").json()
    assert p["ok"] and p["names_same"] and p["target"] == "two"
    assert post("/api/domains/apply", token=p["token"],
                confirm="sky").status_code == 400
    r = post("/api/domains/apply", token=p["token"], confirm="two").json()
    assert r["ok"] and r["names_same"] and ran == []
    assert os.stat(deployment.domains).st_mtime == 1000
    assert "sky" not in groups(deployment.domains.read_text()).values()
    with open(r["backup"], encoding="utf-8") as fh:
        assert fh.read() == LIST
    row = client.app.state.dash.store.audit_log()[0]
    assert (row["action"], row["target"], row["outcome"]) == (
        "group-rename", "two", "applied")
    assert row["detail"] == ("group sky merged into two | "
                             + i18n.NAMES_SAME["en"])


def test_a_long_list(deployment, long_list):
    text = deployment.domains.read_text()
    was = groups(text)
    for old, new in (("golden-harbor", "north"), ("silent-legion", "x"),
                     ("silent-raiders", "golden-harbor")):
        p = plan(deployment, old, new, text)
        assert p.ok, p.blockers
        assert groups(p.rendered) == {
            n: new if g == old else g for n, g in was.items()}
