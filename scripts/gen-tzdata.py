#!/usr/bin/env python3
"""Generate kong/plugins/karna/modules/ka_tzdata.lua from a zoneinfo directory.

    python3 scripts/gen-tzdata.py [zoneinfo dir] [tzdata version]

Karna carries its own time zone rules: the Kong image ships no zoneinfo, and a
schema check that depends on the host would accept a zone on one node and
refuse it on another. Each zone is reduced to its POSIX TZ rule (the footer of
the TZif file), which gives the offset from now on. History is not kept.

A footer can disagree with the transitions the file still lists for the near
future (a change of law already announced, or a DST change that is skipped once).
Those zones also get a `pending` list, the offsets to use until the footer is
right again, for HORIZON years at most. The list starts from the day the script
runs.
"""
import datetime
import os
import re
import struct
import sys
import time

ROOT = sys.argv[1] if len(sys.argv) > 1 else "/usr/share/zoneinfo"
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..",
                   "kong/plugins/karna/modules/ka_tzdata.lua")
SKIP = {"posixrules", "localtime", "Factory"}
SKIP_DIRS = {"posix", "right"}
HORIZON = 12

NAME = r"(?:<[^>]+>|[A-Za-z]+)"
OFF = r"[+-]?\d+(?::\d+)*"
RULE = r"M\d+\.\d\.\d(?:/%s)?" % OFF
FOOTER = re.compile(r"^%s(%s)(?:%s(%s)?,(%s),(%s))?$" % (NAME, OFF, NAME, OFF, RULE, RULE))


def version():
    if len(sys.argv) > 2:
        return sys.argv[2]
    for name in ("+VERSION", "tzdata.zi"):
        path = os.path.join(ROOT, name)
        if os.path.exists(path):
            with open(path) as fh:
                return fh.readline().replace("# version", "").strip()
    sys.exit("tzdata version not found: pass it as the second argument")


def parse(path):
    with open(path, "rb") as fh:
        data = fh.read()
    if data[:4] != b"TZif":
        return None

    def header(at):
        return struct.unpack(">6l", data[at + 20:at + 44])

    isut, isstd, leap, times, types, chars = header(0)
    at = 44 + times * 5 + types * 6 + chars + leap * 8 + isstd + isut
    isut, isstd, leap, times, types, chars = header(at)
    at += 44
    when = struct.unpack(">%dq" % times, data[at:at + 8 * times])
    at += 8 * times
    index = data[at:at + times]
    at += times
    offsets = [struct.unpack(">l", data[at + 6 * i:at + 6 * i + 4])[0] for i in range(types)]
    at += types * 6 + chars + leap * 12 + isstd + isut
    return [(t, offsets[i]) for t, i in zip(when, index)], data[at:].strip(b"\n").decode()


def seconds(text):
    sign = -1 if text.startswith("-") else 1
    parts = [int(p) for p in text.lstrip("+-").split(":")] + [0, 0]
    return sign * (parts[0] * 3600 + parts[1] * 60 + parts[2])


def rule_day(year, rule):
    month, week, wday = (int(x) for x in rule[1:].split("/")[0].split("."))
    first = datetime.date(year, month, 1)
    day = first + datetime.timedelta(days=(wday - first.isoweekday() % 7) % 7 + 7 * (week - 1))
    while day.month != month:
        day -= datetime.timedelta(days=7)
    at = seconds(rule.split("/")[1]) if "/" in rule else 7200
    return (day - datetime.date(1970, 1, 1)).days * 86400 + at


def footer_changes(footer, first, last):
    """(epoch, offset) of every change the footer gives for these years."""
    std, dst, start, end = FOOTER.match(footer).groups()
    std = -seconds(std)
    if not start:
        return [(0, std)]
    dst = -seconds(dst) if dst else std + 3600
    changes = []
    for y in range(first, last + 1):
        changes += [(rule_day(y, start) - std, dst), (rule_day(y, end) - dst, std)]
    return sorted(changes)


def at(changes, epoch):
    return [off for t, off in changes if t <= epoch][-1]


def pending(changes, footer, now):
    """[(until, offset)] while the listed changes and the footer disagree."""
    if not changes:
        return []
    rule = footer_changes(footer, 1970, 2100)
    end = max(changes[-1][0], now)
    points = sorted({now, end} | {t for t, _ in changes + rule if now < t <= end})
    bad = [i for i, t in enumerate(points) if at(changes, t) != at(rule, t)]
    if not bad:
        return []
    if bad[-1] == len(points) - 1:
        sys.exit("rule %r never agrees with the listed changes" % footer)
    out = []
    for i in range(bad[-1] + 1):
        if points[i] > now + HORIZON * 366 * 86400:
            break
        off = at(changes, points[i])
        if out and out[-1][1] == off:
            out.pop()
        out.append((points[i + 1], off))
    return out


def main():
    now = int(time.time())
    zones = {}
    exceptions = {}
    for base, dirs, files in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in files:
            path = os.path.join(base, name)
            zone = os.path.relpath(path, ROOT)
            if zone in SKIP:
                continue
            parsed = parse(path)
            if not parsed:
                continue
            changes, footer = parsed
            if not FOOTER.match(footer):
                sys.exit("%s: unsupported rule %r" % (zone, footer))
            todo = pending(changes, footer, now)
            if todo:
                exceptions[zone] = todo
            zones.setdefault(footer, []).append(zone)

    lines = [
        "-- ka_tzdata: IANA time zone rules, one POSIX TZ rule per group of zones.",
        "--",
        "-- GENERATED by scripts/gen-tzdata.py from tzdata %s. Do not edit by hand." % version(),
        "-- Current and future offsets only, no history. Read by ka_time.lua.",
        "",
        "return {",
        '    version = "%s",' % version(),
        "    rules = {",
    ]
    for footer in sorted(zones):
        lines.append('        ["%s"] = [[' % footer)
        row = ""
        for zone in sorted(zones[footer]):
            if row and len(row) + len(zone) > 78:
                lines.append(row.rstrip())
                row = ""
            row += zone + " "
        lines.append(row.rstrip() + "]],")
    lines += ["    },", "    -- zone -> { until epoch, UTC offset, ... }, then the rule above applies",
              "    pending = {"]
    for zone in sorted(exceptions):
        lines.append('        ["%s"] = { %s },' % (
            zone, ", ".join("%d, %d" % seg for seg in exceptions[zone])))
    lines += ["    },", "}", ""]
    with open(OUT, "w") as fh:
        fh.write("\n".join(lines))
    print("%d zones, %d rules, pending: %s, tzdata %s" % (
        sum(map(len, zones.values())), len(zones), ", ".join(sorted(exceptions)) or "none", version()))


main()
