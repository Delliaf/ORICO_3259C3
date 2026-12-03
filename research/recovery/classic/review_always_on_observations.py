"""Offline review of manually supplied Always On observations.

No device access, measurement instructions, firmware input, or release approval.
The output describes consistency of supplied evidence, not its authenticity.
"""
import argparse
import hashlib
import itertools
import json
from pathlib import Path

EVENTS = ("idle", "restart", "reconnect", "manual_stop", "protective_stop")
PORTS = ("A", "B")
FIELDS = ("same_identity", "rail_on", "spindle_running", "reported_disabled",
          "effective_idle_disabled", "pending_writes", "durable_before_stop",
          "peer_healthy", "protection_preserved")


def classify(record):
    if not isinstance(record, dict):
        raise ValueError("record must be an object")
    if set(record) != {"event", "port", "observations"}:
        raise ValueError("unknown or missing record field")
    event, port, obs = record["event"], record["port"], record["observations"]
    if event not in EVENTS or port not in PORTS or not isinstance(obs, dict):
        raise ValueError("unknown event, port or observations")
    if set(obs) != set(FIELDS) or any(v is not None and type(v) is not bool for v in obs.values()):
        raise ValueError("observations must use exact fields and true/false/null")
    requirements = {"same_identity": True, "protection_preserved": True}
    if event in ("idle", "restart", "reconnect"):
        requirements.update(rail_on=True, spindle_running=True,
                            reported_disabled=True, effective_idle_disabled=True,
                            peer_healthy=True)
    elif event == "manual_stop":
        requirements.update(spindle_running=False, peer_healthy=True)
    # A protective stop may legitimately affect both ports or remove power.
    # Do not impose continued power or unconditional completion on protection.
    unknown = []
    failures = []
    for field, expected in requirements.items():
        if obs[field] is None:
            unknown.append(field)
        elif obs[field] != expected:
            failures.append(field)
    if event == "manual_stop":
        # Clean completion is only supported when write obligations are known.
        if obs["pending_writes"] is None:
            unknown.append("pending_writes")
        elif obs["pending_writes"]:
            if obs["durable_before_stop"] is None:
                unknown.append("durable_before_stop")
            elif not obs["durable_before_stop"]:
                failures.append("durable_before_stop")
    return {"event": event, "port": port,
            "state": "contradiction" if failures else "insufficient" if unknown else "consistent",
            "contradictions": sorted(failures), "unknown": sorted(unknown)}


def review(records):
    if not isinstance(records, list):
        raise ValueError("records must be an array")
    assessed = [classify(r) for r in records]
    slots = {(e, p): [] for e in EVENTS for p in PORTS}
    for result in assessed:
        slots[result["event"], result["port"]].append(result["state"])
    coverage = []
    for (event, port), states in slots.items():
        state = ("contradiction" if "contradiction" in states else
                 "insufficient" if not states or "insufficient" in states else "consistent")
        coverage.append({"event": event, "port": port, "state": state, "records": len(states)})
    return {"records": assessed, "coverage": coverage,
            "contradiction_present": any(r["state"] == "contradiction" for r in assessed),
            "all_slots_consistent": all(r["state"] == "consistent" for r in coverage),
            "physical_qualification_established": False, "release_approved": False,
            "scope": "supplied observation consistency only; no authenticity, duration, causal, or electrical validation"}


def selftest():
    checks = 0
    states = {"consistent": 0, "insufficient": 0, "contradiction": 0}
    # Independent truth table for the six required positive observations in normal operation.
    for event, port, vals in itertools.product(EVENTS[:3], PORTS, itertools.product((True, False, None), repeat=7)):
        obs = dict.fromkeys(FIELDS)
        for key, value in zip(("same_identity", "rail_on", "spindle_running", "reported_disabled",
                               "effective_idle_disabled", "peer_healthy", "protection_preserved"), vals):
            obs[key] = value
        want = "contradiction" if False in vals else "insufficient" if None in vals else "consistent"
        got = classify({"event": event, "port": port, "observations": obs})["state"]
        assert got == want
        states[got] += 1
        checks += 1
    # Manual stop: independently enumerate state and write obligation combinations.
    for port, vals in itertools.product(PORTS, itertools.product((True, False, None), repeat=6)):
        obs = dict.fromkeys(FIELDS)
        keys = ("same_identity", "spindle_running", "peer_healthy", "protection_preserved",
                "pending_writes", "durable_before_stop")
        obs.update(zip(keys, vals))
        identity, spindle, peer, protection, pending, durable = vals
        bad = identity is False or spindle is True or peer is False or protection is False or (pending is True and durable is False)
        missing = None in (identity, spindle, peer, protection, pending) or (pending is True and durable is None)
        want = "contradiction" if bad else "insufficient" if missing else "consistent"
        got = classify({"event": "manual_stop", "port": port, "observations": obs})["state"]
        assert got == want
        states[got] += 1
        checks += 1
    # Protective stop: power and spindle states are not required to remain on.
    for port, vals in itertools.product(PORTS, itertools.product((True, False, None), repeat=5)):
        obs = dict.fromkeys(FIELDS)
        obs.update(zip(("same_identity", "protection_preserved", "rail_on", "spindle_running", "peer_healthy"), vals))
        want = "contradiction" if False in vals[:2] else "insufficient" if None in vals[:2] else "consistent"
        got = classify({"event": "protective_stop", "port": port, "observations": obs})["state"]
        assert got == want
        states[got] += 1
        checks += 1
    # A complete synthetic set is still not physical qualification or release approval.
    complete = []
    for event, port in itertools.product(EVENTS, PORTS):
        obs = dict.fromkeys(FIELDS, True)
        if event == "manual_stop":
            obs["spindle_running"] = False
        complete.append({"event": event, "port": port, "observations": obs})
    result = review(complete)
    assert result["all_slots_consistent"] and not result["release_approved"] and not result["physical_qualification_established"]
    assert not review(complete[:-1])["all_slots_consistent"]
    # Repeated successful records must not hide a prior contradiction.
    bad = json.loads(json.dumps(complete[0]))
    bad["observations"]["rail_on"] = False
    assert review(complete + [bad])["contradiction_present"]
    assert not review(complete + [bad])["all_slots_consistent"]
    # Actual report-only evidence cannot establish electrical or effective state.
    report_only = dict.fromkeys(FIELDS)
    report_only["reported_disabled"] = False
    assert classify({"event": "idle", "port": "A", "observations": report_only})["state"] == "contradiction"
    report_only["reported_disabled"] = True
    assert classify({"event": "idle", "port": "A", "observations": report_only})["state"] == "insufficient"
    invalid = 0
    for field, value in (("rail_on", 1), ("rail_on", "true"), ("extra", True)):
        bad = json.loads(json.dumps(complete[0]))
        bad["observations"][field] = value
        try:
            classify(bad)
        except ValueError:
            invalid += 1
        else:
            raise AssertionError("invalid input accepted")
    assert invalid == 3
    return {"synthetic_cases": checks, "outcomes": states, "invalid_inputs_rejected": invalid,
            "coverage_and_report_controls": 6, "physical_qualification_established": False,
            "release_approved": False}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("observations", nargs="?", type=Path)
    parser.add_argument("--selftest", action="store_true")
    args = parser.parse_args()
    if args.selftest and args.observations is None:
        print(json.dumps(selftest(), sort_keys=True))
    elif not args.selftest and args.observations is not None:
        print(json.dumps(review(json.loads(args.observations.read_text())), indent=2, sort_keys=True))
    else:
        parser.error("provide observations JSON or --selftest")
