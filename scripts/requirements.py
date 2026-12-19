#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Keeps the summary at the top of REQUIREMENTS.md in step with its detail tables.

Each detail table row is one SRS requirement, such as R4.7 or S9.3, with its status in the third column:
  ✅ Done   🚧 In progress   ⬜ Not started   ➖ Not in this repository (left out of the counts)
Each "### R4 | Day-view schedule" heading starts a requirement's table.

  python3 scripts/requirements.py           rewrite the summary between the summary markers
  python3 scripts/requirements.py --check   exit 1 if the summary is out of date (run on every pull request)
"""
import pathlib
import re
import sys

FILE = pathlib.Path(__file__).resolve().parent.parent / "REQUIREMENTS.md"
START, END = "<!-- summary:start -->", "<!-- summary:end -->"
STATUSES = [("✅", "Done"), ("🚧", "In progress"), ("⬜", "Not started")]
NA = "➖"
HEADING = re.compile(r"^###\s+([RS]\d+)\s*\|\s*(.+?)\s*$")
ROW = re.compile(r"^\|\s*([RS]\d+(?:\.\d+)?[a-z]?)\s*\|[^|]*\|\s*([^|]*?)\s*\|")


def parse(text):
    """Returns [(id, title, [status emoji, ...])] in document order."""
    reqs, current = [], None
    for line in text.split(END, 1)[-1].splitlines():
        if m := HEADING.match(line):
            current = (m.group(1), m.group(2), [])
            reqs.append(current)
        elif current and (m := ROW.match(line)):
            cell = m.group(2)
            found = [e for e, _ in STATUSES if e in cell] + ([NA] if NA in cell else [])
            if len(found) != 1:
                sys.exit(f"REQUIREMENTS.md: {m.group(1)} needs exactly one status of ✅ 🚧 ⬜ ➖, found {cell!r}")
            current[2].append(found[0])
    return reqs


def rollup(statuses):
    counted = [s for s in statuses if s != NA]
    if not counted:
        return NA, "Not in this repository"
    done = counted.count("✅")
    if done == len(counted):
        return "✅", "Done"
    if all(s == "⬜" for s in counted):
        return "⬜", "Not started"
    return "🚧", "In progress"


def summary(reqs):
    out = ["| | ✅ Done | 🚧 In progress | ⬜ Not started |", "|---|---|---|---|"]
    for prefix, name in (("R", "Launch day requirements"), ("S", "Stretch requirements")):
        subs = [s for rid, _, st in reqs if rid.startswith(prefix) for s in st]
        out.append(f"| {name} | " + " | ".join(str(subs.count(e)) for e, _ in STATUSES) + " |")
    for prefix, name in (("R", "Launch day requirements"), ("S", "Stretch requirements")):
        out += ["", f"**{name}**", "", "| ID | Requirement | Status | Done |", "|---|---|---|---|"]
        for rid, title, st in reqs:
            if not rid.startswith(prefix):
                continue
            emoji, word = rollup(st)
            counted = [s for s in st if s != NA]
            done = f"{counted.count('✅')} of {len(counted)}" if counted else "–"
            out.append(f"| [{rid}](#{anchor(rid, title)}) | {title} | {emoji} {word} | {done} |")
    return "\n".join(out)


def anchor(rid, title):
    # GitHub's heading anchors: lower case, punctuation dropped, spaces to hyphens.
    s = f"{rid} | {title}".lower()
    s = re.sub(r"[^\w\- ]", "", s)
    return s.replace(" ", "-")


def main():
    text = FILE.read_text(encoding="utf-8")
    if START not in text or END not in text:
        sys.exit(f"REQUIREMENTS.md needs the {START} and {END} markers")
    head, rest = text.split(START, 1)
    _, tail = rest.split(END, 1)
    new = f"{head}{START}\n{summary(parse(text))}\n{END}{tail}"
    if "--check" in sys.argv:
        if new != text:
            sys.exit("REQUIREMENTS.md: the summary is out of date. Run python3 scripts/requirements.py and commit the result.")
        print("REQUIREMENTS.md summary is up to date.")
    elif new != text:
        FILE.write_text(new, encoding="utf-8")
        print("Updated the summary in REQUIREMENTS.md.")


if __name__ == "__main__":
    main()
