"""
Description-based CVE version matching and impact summary generation.

keywordSearch returns every CVE whose description mentions a word, most of
which belong to unrelated software. A candidate CVE counts only when its
description names the product immediately followed by affected versions and
the detected version falls inside one of them.
"""

import re

_V = (
    r"(?:versions?\s+)?v?"
    r"(\d+(?:\.\d+)*"
    r"(?:(?:[.-]?(?:alpha|beta|pre|rc)\d*)"
    r"|(?:[.-]m\d+)"
    r"|(?:(?:pl|p)\d+)"
    r"|(?:[a-z](?![a-z0-9])))?)"
    r"(?:[\w+-]|(?:\.(?=\w)))*"
)   # group 1: numeric part + optional pre/post-release patch suffix
# (clause, has lower bound, upper bound inclusive)
_RANGE_CLAUSES = (
    (re.compile(rf"from\s+{_V}\s+(?:before|until)\s+{_V}", re.I), True, False),
    (re.compile(rf"(?:from\s+)?{_V}\s+(?:through|to)\s+{_V}", re.I), True, True),
    (re.compile(rf"(?:before|prior\s+to|<)\s*{_V}", re.I), False, False),
    (re.compile(rf"(?:through|up\s+to(?:\s+and\s+including)?|<=)\s*{_V}", re.I), False, True),
    (re.compile(rf"{_V}\s+and\s+(?:earlier|prior|below|older)", re.I), False, True),
)
_RANGE_LEAD = re.compile(r"[\s:,]*")
_RANGE_SEP  = re.compile(r"\s*(?:,|;|\band\b|\bor\b)?\s*", re.I)

_VERSION_TOKEN = re.compile(
    r"\s*v?(\d+(?:\.\d+)*)"
    r"(?:(?:[.-]?(alpha|beta|pre|rc)|[.-](m))(\d*)"
    r"|(pl|p)(\d+)"
    r"|([a-z])(?![a-z0-9]))?",
    re.IGNORECASE,
)
_PRE_RANK = {"m": 0, "alpha": 1, "beta": 2, "pre": 3, "rc": 4}

VersionKey = tuple[tuple[int, ...], int, int | str, int]


def _version_key(version) -> VersionKey | None:
    """Comparable key preserving pre-release and post-release patch suffixes.

    Returns ``(nums, stage, tag, num)`` where ``stage`` is:
        -1 : pre-release (``-M1``, ``rc3``, ``alpha1``, ``beta2``, ``pre1``)
         0 : bare release (``2.4``, ``9.3``, ``10.6``)
        +1 : post-release patch (``9.3p1`` < ``9.3p2``, ``1.3.5a`` < ``1.3.5b``)

    Trailing zero components are normalised so ``2.4.0 == 2.4``.
    """
    m = _VERSION_TOKEN.match(str(version or ""))
    if not m:
        return None
    parts = [int(p) for p in m.group(1).split(".")]
    while len(parts) > 1 and parts[-1] == 0:   # 2.4.0 == 2.4
        parts.pop()
    nums = tuple(parts)

    pre_tag = m.group(2) or m.group(3)
    if pre_tag:
        pre_num = int(m.group(4)) if m.group(4) else 0
        return (nums, -1, _PRE_RANK.get(pre_tag.lower(), 0), pre_num)
    if m.group(5):
        return (nums, 1, m.group(5).lower(), int(m.group(6)))
    if m.group(7):
        return (nums, 1, m.group(7).lower(), 0)
    return (nums, 0, "", 0)


def _version_covers_upper(key: VersionKey, high: VersionKey, inclusive: bool) -> bool:
    """True when *key* falls below (or at, if *inclusive*) the upper bound *high*.

    When *inclusive* is True and *high* is a bare release (no suffix, e.g.
    ``"through 10.6"``), post-release patch variants of that exact release
    (``"10.6p1"``) are covered too. An explicit suffix on *high* (``"through 9.3p1"``)
    is enforced strictly so ``"9.3p2"`` is excluded.
    """
    if key < high:
        return True
    if not inclusive:
        return False
    if key == high:
        return True
    return high[1] == 0 and key[0] == high[0] and key[1] > 0


def _version_matches_exact(detected: VersionKey, stated: VersionKey) -> bool:
    """True when *detected* matches an exact stated version *stated*.

    A bare stated version (``"OpenSSH 7.2"``) covers its portable/patch
    variants (``"7.2p2"``), whereas an explicit suffix (``"7.2p1"``) only
    matches that exact patch level.
    """
    if detected == stated:
        return True
    return stated[1] == 0 and detected[0] == stated[0] and detected[1] > 0


def _match_range_clause(text: str, pos: int):
    """The first _RANGE_CLAUSES entry matching at *pos*: (match, has_lower, inclusive) or None."""
    for clause_re, has_lower, inclusive in _RANGE_CLAUSES:
        clause = clause_re.match(text, pos)
        if clause:
            return clause, has_lower, inclusive
    return None


def _described_ranges(description: str, name_re: re.Pattern) -> list[tuple]:
    """(low, high, high_inclusive) ranges stated right after the product name."""
    text = " ".join(description.split())   # also folds \n and \xa0
    ranges = []
    for m in name_re.finditer(text):
        pos = _RANGE_LEAD.match(text, m.end()).end()
        while (found := _match_range_clause(text, pos)) is not None:
            clause, has_lower, inclusive = found
            bounds = [_version_key(v) for v in clause.groups()]
            low, high = bounds if has_lower else (None, bounds[0])
            if high is not None and (not has_lower or low is not None):
                ranges.append((low, high, inclusive))
            pos = _RANGE_SEP.match(text, clause.end()).end()
    return ranges


def _version_in_ranges(version: str, ranges: list[tuple]) -> bool:
    key = _version_key(version)
    if key is None:
        return False
    return any(
        (low is None or key >= low) and _version_covers_upper(key, high, inclusive)
        for low, high, inclusive in ranges
    )


def _keyword_candidates(cves: list[dict], name: str, version: str,
                        cpe_checked: bool, exclude: set[str]) -> list[dict]:
    """CVEs from a description search that are about *name* and affect *version*.

    cpe_checked: the service also had a cpeName query. NVD already matched
    its analysed CVEs against CPEs, so only unanalysed ones can add anything.
    exclude: CVE IDs that query already confirmed.
    """
    name_re = re.compile(r"(?<![\w-])" + r"\s+".join(map(re.escape, name.split()))
                         + r"(?![\w-])", re.I)
    found = []
    for cve in cves:
        if cve.get("cve_id") in exclude or (cpe_checked and cve.get("analysed")):
            continue
        ranges = _described_ranges(cve.get("description") or "", name_re)
        if ranges and _version_in_ranges(version, ranges):
            found.append(cve)
    return found


# ══════════════════════════════════════════════════════════════════
#  Impact analysis (heuristic summary)
# ══════════════════════════════════════════════════════════════════

_ATTACK_HINTS = (
    ("allows code execution", re.compile(
        r"\bcode execution\b|\brce\b|\bcommand injection\b|\barbitrary (?:code|commands?)\b", re.I)),
    ("can cause denial of service", re.compile(
        r"\bdenial[- ]of[- ]service\b|\bdos\b|\bcrash(?:es|ed|ing)?\b|\bhang(?:s|ing)?\b"
        r"|\bresource exhaustion\b|\buncontrolled resource consumption\b", re.I)),
    ("privilege escalation", re.compile(
        r"\bprivilege escalation\b|\bescalat(?:e|es|ed|ing|ion)\b|\belevation of privileges?\b"
        r"|\belevat(?:e|es|ing) (?:\w+ ){0,2}privileges?\b"
        r"|\bexecut\w* (?:\w+ ){0,3}with (?:elevated|higher|root|system|administrator) privileges\b"
        r"|\bgain(?:s|ed|ing)? (?:\w+ )?privileges?\b|\b(?:as|to|gain|obtain) root\b"
        r"|\broot (?:privileges?|access|shell)\b", re.I)),
    ("information leak", re.compile(
        r"\binformation disclosure\b|\bleak(?:s|ed|ing|age)?\b|\bexfiltrat\w*"
        r"|\bsensitive (?:information|data)\b", re.I)),
    ("authentication bypass", re.compile(
        r"\b(?:authentication|auth) bypass\b|\bbypass(?:es|ing)? (?:the )?authentication\b", re.I)),
)
_REMOTE_HINT = re.compile(r"\bremote(?:ly)?\b", re.I)


def generate_impact_summary(cve: dict, service_info: dict, affected_ips: list[str]) -> str:
    """
    One-line impact summary for an alert, with " | " between its parts.

    It names the affected service and how many hosts run it (flagging a
    candidate match whose versions come from the description), whether CISA
    lists the CVE as exploited in the wild, how it can be attacked (remote
    per the CVSS attack vector, plus whole-word cues from the description),
    its CWE weaknesses, and a recommendation scaled to KEV status, severity
    and score.
    """
    desc = cve["description"]
    severity = cve["severity"]
    score = cve["score"]
    product = service_info["product"]
    version = service_info.get("version", "")
    ip_count = len(affected_ips)

    vector = cve.get("attack_vector")
    remote = vector == "NETWORK" if vector else bool(_REMOTE_HINT.search(desc))
    attack_hints = ["remotely exploitable"] if remote else []
    attack_hints += [hint for hint, cue in _ATTACK_HINTS if cue.search(desc)]

    lines = []
    candidate = service_info.get("match_type") == "candidate"
    if candidate:
        lines.append(f"Candidate match: {product} {version} on {ip_count} host(s); affected "
                     f"versions taken from the CVE description, not yet confirmed by NVD")
    else:
        lines.append(f"Affected service: {product} {version} on {ip_count} host(s)")

    if cve.get("kev"):
        lines.append("CISA KEV: known exploited in the wild")

    distro = service_info.get("distro")
    if distro:
        lines.append(
            f"Distro package ({distro}): verify vendor advisory — patches may be backported"
        )

    if attack_hints:
        lines.append(f"Attack vector: {', '.join(attack_hints)}")

    cwes = cve.get("cwes") or []
    if cwes:
        lines.append(f"Weakness: {', '.join(cwes)}")

    if candidate:
        lines.append("Verify the affected versions before remediation")
    elif cve.get("kev") or severity == "CRITICAL" or (score and score >= 9.0):
        lines.append("ACTION REQUIRED: Update or isolate this service immediately")
    elif severity == "HIGH" or (score and score >= 7.0):
        lines.append("Recommendation: Prioritise updating this service")
    elif severity == "MEDIUM" or (score and score >= 4.0):
        lines.append("Recommendation: Plan update in the next cycle")
    else:
        lines.append("Low risk — monitor")

    return " | ".join(lines)
