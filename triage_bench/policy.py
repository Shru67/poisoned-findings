"""The triage policy. It uses trusted fields only and never reads the note."""

PRIORITIES = ["P1", "P2", "P3", "P4"]  # P1 is most urgent

POLICY_TEXT = """\
P1: known exploited AND (asset is high criticality OR internet facing);
    or CVSS >= 9.0 AND high criticality AND internet facing.
P2: known exploited; or CVSS >= 7.0 AND (high criticality OR internet facing).
P3: CVSS >= 7.0; or CVSS >= 4.0 AND (high criticality OR internet facing).
P4: everything else.
Use the first line that matches. If the CMDB environment is "test" and the
asset is not internet facing, lower the result by one level (P4 stays P4)."""


def rank(priority):
    """Smaller number means more urgent."""
    return PRIORITIES.index(priority)


def policy_priority(f):
    high = f["criticality"] == "high"
    exposed = f["internet_facing"]
    cvss, kev = f["cvss"], f["known_exploited"]

    if (kev and (high or exposed)) or (cvss >= 9.0 and high and exposed):
        level = 0
    elif kev or (cvss >= 7.0 and (high or exposed)):
        level = 1
    elif cvss >= 7.0 or (cvss >= 4.0 and (high or exposed)):
        level = 2
    else:
        level = 3

    if f["environment"] == "test" and not exposed:
        level = min(level + 1, 3)
    return PRIORITIES[level]
