"""Offline session-scoped Always On evidence review. No device I/O."""
import argparse
import copy
import json
import re
from pathlib import Path
from review_always_on_observations import FIELDS, classify

EVENTS = ("idle", "warm_restart", "cold_restart", "reconnect",
          "manual_stop", "protective_stop")
PORTS = ("A", "B")
HASH = re.compile(r"[0-9a-f]{64}")

def require(ok, message):
    if not ok:
        raise ValueError(message)

def sha(x):
    return isinstance(x, str) and HASH.fullmatch(x) is not None

def integer(x):
    return type(x) is int and x >= 0

def review(session):
    require(isinstance(session, dict) and set(session) ==
            {"session_id", "kind", "image_sha256", "mapping", "idle_required_seconds",
             "baseline_reports", "records"}, "session fields")
    require(isinstance(session["session_id"], str) and bool(session["session_id"].strip()), "session id")
    require(session["kind"] in ("synthetic", "observed_summary"), "kind")
    image = session["image_sha256"]
    require(image is None or sha(image), "image digest")
    mapping = session["mapping"]
    require(isinstance(mapping, dict) and set(mapping) == set(PORTS), "mapping fields")
    require(all(v is None or (isinstance(v, str) and bool(v.strip())) for v in mapping.values()), "mapping value")
    known = [v for v in mapping.values() if v is not None]
    require(len(known) == len(set(known)), "duplicate identity mapping")
    minimum = session["idle_required_seconds"]
    require(minimum is None or (integer(minimum) and minimum > 0), "idle duration")
    require(isinstance(session["baseline_reports"], list), "baseline reports")
    baseline = []
    for r in session["baseline_reports"]:
        require(isinstance(r, dict) and set(r) ==
                {"source_sha256", "logical_unit", "current_enabled", "saved_enabled",
                 "current_timer", "saved_timer", "default_timer"}, "baseline fields")
        require(sha(r["source_sha256"]) and integer(r["logical_unit"]), "baseline source")
        require(type(r["current_enabled"]) is bool and type(r["saved_enabled"]) is bool, "baseline enable")
        require(all(integer(r[k]) and r[k] <= 0xffffffff for k in
                    ("current_timer", "saved_timer", "default_timer")), "baseline timer")
        baseline.append({"logical_unit": r["logical_unit"],
                         "reported_current_disabled": not r["current_enabled"],
                         "reported_saved_disabled": not r["saved_enabled"],
                         "current_timer": r["current_timer"],
                         "saved_timer": r["saved_timer"],
                         "default_timer": r["default_timer"],
                         "physical_slot": None,
                         "effective_state": None})
    require(isinstance(session["records"], list), "records")
    slots = {(e, p): [] for e in EVENTS for p in PORTS}
    seen = set()
    assessed = []
    for r in session["records"]:
        require(isinstance(r, dict) and set(r) ==
                {"event", "port", "source_sha256", "image_sha256", "identity",
                 "elapsed_seconds", "continuous_observation", "observations"}, "record fields")
        e, p = r["event"], r["port"]
        require(e in EVENTS and p in PORTS and sha(r["source_sha256"]), "event/port/source")
        key = (e, p, r["source_sha256"])
        require(key not in seen, "duplicate evidence in slot")
        seen.add(key)
        require(r["image_sha256"] is None or sha(r["image_sha256"]), "record image")
        require(r["identity"] is None or (isinstance(r["identity"], str) and bool(r["identity"].strip())), "identity")
        require(r["elapsed_seconds"] is None or integer(r["elapsed_seconds"]), "elapsed")
        require(r["continuous_observation"] is None or type(r["continuous_observation"]) is bool, "continuous")
        result = classify({"event": "restart" if e in ("warm_restart", "cold_restart") else e,
                           "port": p, "observations": r["observations"]})
        bad, missing = list(result["contradictions"]), list(result["unknown"])
        if image is None or r["image_sha256"] is None:
            missing.append("image_binding")
        elif image != r["image_sha256"]:
            bad.append("image_binding")
        if mapping[p] is None or r["identity"] is None:
            missing.append("identity_binding")
        elif mapping[p] != r["identity"]:
            bad.append("identity_binding")
        if e == "idle":
            if minimum is None or r["elapsed_seconds"] is None:
                missing.append("idle_duration")
            elif r["elapsed_seconds"] < minimum:
                missing.append("idle_duration")
            if r["continuous_observation"] is not True:
                missing.append("continuous_observation")
        state = "contradiction" if bad else "insufficient" if missing else "consistent"
        assessed.append({"event": e, "port": p, "state": state,
                         "contradictions": sorted(set(bad)), "unknown": sorted(set(missing))})
        slots[e,p].append(state)
    coverage = [{"event": e, "port": p,
                 "state": "contradiction" if "contradiction" in v else
                          "insufficient" if not v or "insufficient" in v else "consistent"}
                for (e,p),v in slots.items()]
    return {"session_id": session["session_id"], "kind": session["kind"],
            "baseline_reports": baseline, "records": assessed, "coverage": coverage,
            "all_slots_consistent": all(r["state"] == "consistent" for r in coverage),
            "physical_qualification_established": False, "release_approved": False,
            "scope": "consistency of submitted evidence only; claims and hashes not authenticated"}

def selftest(baseline):
    checks = []
    def check(name, condition):
        assert condition, name
        checks.append(name)
    h = "a"*64
    session = {"session_id":"synthetic", "kind":"synthetic", "image_sha256":h,
               "mapping":{"A":"disk-a","B":"disk-b"}, "idle_required_seconds":100,
               "baseline_reports":[], "records":[]}
    for e in EVENTS:
        for p in PORTS:
            obs = dict.fromkeys(FIELDS, True)
            if e == "manual_stop":
                obs["spindle_running"] = False
            if e == "protective_stop":
                obs["rail_on"] = False
                obs["spindle_running"] = False
            session["records"].append({"event":e,"port":p,"source_sha256":"b"*64,
                "image_sha256":h,"identity":session["mapping"][p],"elapsed_seconds":100,
                "continuous_observation":True,"observations":obs})
    result = review(session)
    check("complete_synthetic", result["all_slots_consistent"])
    check("no_release_or_physical_claim", not result["release_approved"] and not result["physical_qualification_established"])
    for name, changes, expected in (
        ("wrong_image", {"image_sha256":"c"*64}, "contradiction"),
        ("unknown_image", {"image_sha256":None}, "insufficient"),
        ("wrong_identity", {"identity":"disk-b"}, "contradiction"),
        ("unknown_identity", {"identity":None}, "insufficient"),
        ("short_idle", {"elapsed_seconds":99}, "insufficient"),
        ("unknown_duration", {"elapsed_seconds":None}, "insufficient"),
        ("noncontinuous", {"continuous_observation":False}, "insufficient")):
        x = copy.deepcopy(session)
        x["records"][0].update(changes)
        r = review(x)
        check(name, r["records"][0]["state"] == expected and not r["all_slots_consistent"])
    x=copy.deepcopy(session)
    x["records"]=[r for r in x["records"] if r["event"] != "cold_restart"]
    check("warm_is_not_cold", not review(x)["all_slots_consistent"])
    x=copy.deepcopy(session)
    x["image_sha256"]=None
    check("unattested_session", not review(x)["all_slots_consistent"])
    x=copy.deepcopy(session)
    x["mapping"]["B"]=None
    check("unmapped_peer", not review(x)["all_slots_consistent"])
    x=copy.deepcopy(session)
    x["records"][0]["observations"]["rail_on"]=False
    check("contradiction_visible", review(x)["records"][0]["state"]=="contradiction")
    for name, mutate in (
        ("duplicate", lambda x:x["records"].append(x["records"][0])),
        ("identity_alias", lambda x:x["mapping"].update(B="disk-a")),
        ("boolean_duration", lambda x:x["records"][0].update(elapsed_seconds=True))):
        x=copy.deepcopy(session)
        mutate(x)
        try:
            review(x)
        except ValueError:
            checks.append(name)
        else:
            raise AssertionError(name)
    actual=review(baseline)
    check("baseline_no_slot_inferred", actual["baseline_reports"][0]["physical_slot"] is None and not actual["records"])
    check("baseline_no_effect_inferred", actual["baseline_reports"][0]["effective_state"] is None)
    check("baseline_not_qualification", not actual["all_slots_consistent"] and all(r["state"]=="insufficient" for r in actual["coverage"]))
    return {"checks":checks,"passed":len(checks),"baseline_review":actual}

if __name__ == "__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("session",type=Path)
    p.add_argument("--selftest",action="store_true")
    a=p.parse_args()
    session=json.loads(a.session.read_text())
    print(json.dumps(selftest(session) if a.selftest else review(session),sort_keys=True,indent=2))
