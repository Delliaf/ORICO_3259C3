#!/usr/bin/env python3
"""Offline review of DECLARED stock/candidate observations; not device acquisition."""
import argparse
import copy
import json
from pathlib import Path

STOCK = "6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f"
CANDIDATE = "03dc56137b38034441e782400dd397e8341d7fa7f3ac0fe050fec2119c717d39"
MATCH = ("board_id", "medium_id", "conditions_id", "method_id")
REQUIRED_TRUE = ("continuous", "nonperturbing", "initial_spinning")
ANOMALIES = ("unexpected_reset", "unexpected_error", "unexpected_rail_loss",
             "data_mismatch", "peer_effect", "loss_of_observability")


def positive(v):
    return type(v) is int and v > 0


def identifier(v):
    return type(v) is str and bool(v.strip()) and v == v.strip()


def review(record):
    missing, conflicts, stop = [], [], []
    def result(status):
        return dict(status=status, missing=sorted(set(missing)),
                    conflicts=sorted(set(conflicts)), stop=sorted(set(stop)),
                    reported_mode_is_not_oracle=True, physical_qualification=False,
                    admission=False, release=False, durability_proven=False)
    if not isinstance(record, dict):
        conflicts.append("record_not_object")
        return result("invalid")
    stock, candidate = record.get("stock"), record.get("candidate")
    minimum, margin = record.get("minimum_duration_s"), record.get("minimum_after_stock_transition_s")
    for k, v in (("minimum_duration_s", minimum), ("minimum_after_stock_transition_s", margin)):
        if v is None:
            missing.append(k)
        elif not positive(v):
            conflicts.append(k)
    for name, row, expected in (("stock", stock, STOCK), ("candidate", candidate, CANDIDATE)):
        if row is None:
            missing.append(name)
            continue
        if not isinstance(row, dict):
            conflicts.append(name)
            continue
        def need(k): missing.append(name + "." + k)
        def bad(k): conflicts.append(name + "." + k)
        def halt(k): stop.append(name + "." + k)
        image = row.get("image_sha256")
        if image is None:
            need("image_sha256")
        elif image != expected:
            halt("wrong_image")
        for k in MATCH + ("session_id", "source_id"):
            if row.get(k) is None:
                need(k)
            elif not identifier(row[k]):
                bad(k)
        for k in REQUIRED_TRUE + ANOMALIES:
            v = row.get(k)
            if v is None:
                need(k)
            elif type(v) is not bool:
                bad(k)
            elif k in ANOMALIES and v:
                halt(k)
            elif k in REQUIRED_TRUE and not v:
                need(k + "_not_established")
        duration = row.get("duration_s")
        if duration is None:
            need("duration_s")
        elif not positive(duration):
            bad("duration_s")
        elif positive(minimum) and duration < minimum:
            need("duration_below_declared_minimum")
        event = row.get("first_spindle_stop")
        if event is None:
            need("first_spindle_stop")
        elif not isinstance(event, dict):
            bad("first_spindle_stop")
        else:
            state, t, reason = event.get("state"), event.get("elapsed_s"), event.get("classification")
            if state == "none_observed":
                if t is not None or reason is not None:
                    bad("stop_absent_has_details")
            elif state == "observed":
                if not positive(t):
                    bad("stop_time")
                elif positive(duration) and t > duration:
                    bad("stop_outside_window")
                if reason not in ("automatic_idle", "explicit", "protective", "unknown"):
                    bad("stop_classification")
                elif reason != "automatic_idle":
                    halt("non_idle_or_unclassified_stop")
                if name == "candidate":
                    halt("spindle_stop_observed")
            else:
                bad("stop_state")
        # A reported enabled/disabled mode bit is metadata, not the spindle oracle.
        reported = row.get("reported_standby_enabled")
        if reported is not None and type(reported) is not bool:
            bad("reported_standby_enabled")
    if isinstance(stock, dict) and isinstance(candidate, dict):
        for k in MATCH:
            if identifier(stock.get(k)) and identifier(candidate.get(k)) and stock[k] != candidate[k]:
                conflicts.append("pair." + k)
        for k in ("session_id", "source_id"):
            if identifier(stock.get(k)) and stock.get(k) == candidate.get(k):
                conflicts.append("pair.reused_" + k)
        sd, cd = stock.get("duration_s"), candidate.get("duration_s")
        if positive(sd) and positive(cd) and cd < sd:
            missing.append("candidate.window_shorter_than_stock")
        se = stock.get("first_spindle_stop")
        if isinstance(se, dict):
            if se.get("state") != "observed" or se.get("classification") != "automatic_idle":
                missing.append("stock.automatic_idle_transition_not_established")
            elif positive(se.get("elapsed_s")) and positive(cd) and positive(margin):
                if cd < se["elapsed_s"] + margin:
                    missing.append("candidate.window_below_declared_post_transition_margin")
    if stop: return result("stop_review")
    if conflicts: return result("invalid")
    if missing: return result("insufficient")
    return result("consistent_declared_pair_only")


def unique_keys(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate key")
        out[key] = value
    return out


def fixture():
    def row(image, session, event):
        return dict(image_sha256=image, board_id="fixture-board", medium_id="fixture-medium",
                    conditions_id="fixture-conditions", method_id="fixture-method",
                    session_id=session, source_id=session + "-source", duration_s=100,
                    first_spindle_stop=event, reported_standby_enabled=True,
                    **{k: True for k in REQUIRED_TRUE}, **{k: False for k in ANOMALIES})
    return dict(minimum_duration_s=80, minimum_after_stock_transition_s=20,
                stock=row(STOCK, "s", dict(state="observed", elapsed_s=60, classification="automatic_idle")),
                candidate=row(CANDIDATE, "c", dict(state="none_observed")))


def selftest():
    base = fixture()
    cases = []
    def check(label, expected, edit=lambda r: None):
        r = copy.deepcopy(base)
        edit(r)
        actual = review(r)
        assert actual["status"] == expected, (label, actual)
        assert not any(actual[k] for k in ("physical_qualification", "admission", "release", "durability_proven"))
        cases.append(label)
    def setrow(which, k, v):
        return lambda r: r[which].update({k: v})
    check("reported_enabled_both", "consistent_declared_pair_only")
    check("reported_disabled_candidate", "consistent_declared_pair_only", setrow("candidate","reported_standby_enabled",False))
    check("reported_unknown_candidate", "consistent_declared_pair_only", setrow("candidate","reported_standby_enabled",None))
    check("wrong_image", "stop_review", setrow("candidate","image_sha256",STOCK))
    check("unknown_image", "insufficient", setrow("candidate","image_sha256",None))
    check("unknown_stock_event", "insufficient", setrow("stock","first_spindle_stop",None))
    check("stock_never_stops", "insufficient", setrow("stock","first_spindle_stop",{"state":"none_observed"}))
    check("candidate_stops", "stop_review", setrow("candidate","first_spindle_stop",base["stock"]["first_spindle_stop"]))
    for k in MATCH:
        check("mismatched_"+k, "invalid", setrow("candidate",k,"other"))
    check("reused_session", "invalid", setrow("candidate","session_id","s"))
    check("reused_source", "invalid", setrow("candidate","source_id","s-source"))
    check("unknown_mapping", "insufficient", setrow("candidate","medium_id",None))
    for k in REQUIRED_TRUE:
        check("not_"+k, "insufficient", setrow("candidate",k,False))
    check("shorter_window", "insufficient", setrow("candidate","duration_s",90))
    check("short_margin", "insufficient", lambda r:r.update(minimum_after_stock_transition_s=50))
    check("bool_duration", "invalid", setrow("candidate","duration_s",True))
    check("missing_duration", "insufficient", setrow("candidate","duration_s",None))
    check("invalid_stop_time", "invalid", setrow("stock","first_spindle_stop",{"state":"observed","elapsed_s":110,"classification":"automatic_idle"}))
    check("protective_stock_stop", "stop_review", setrow("stock","first_spindle_stop",{"state":"observed","elapsed_s":60,"classification":"protective"}))
    check("contradictory_none", "invalid", setrow("candidate","first_spindle_stop",{"state":"none_observed","elapsed_s":10}))
    for k in ANOMALIES:
        check(k, "stop_review", setrow("candidate",k,True))
    check("stop_over_missing", "stop_review", lambda r:r["candidate"].update(data_mismatch=True, duration_s=None))
    check("stop_without_stock_record", "stop_review", lambda r:(r.pop("stock"),r["candidate"].update(first_spindle_stop=base["stock"]["first_spindle_stop"])))
    check("missing_margin", "insufficient", lambda r:r.pop("minimum_after_stock_transition_s"))
    check("zero_margin", "invalid", lambda r:r.update(minimum_after_stock_transition_s=0))
    check("invalid_boolean", "invalid", setrow("candidate","continuous",1))
    check("invalid_row", "invalid", lambda r:r.update(stock=[]))
    try:
        json.loads('{"stock":null,"stock":{}}', object_pairs_hook=unique_keys)
        raise AssertionError("duplicate accepted")
    except ValueError:
        cases.append("duplicate_json_key")
    return {"synthetic_checks": len(cases), "checks": cases, "outcome": "pass"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("record", nargs="?")
    parser.add_argument("--selftest", action="store_true")
    args = parser.parse_args()
    if args.selftest and not args.record:
        print(json.dumps(selftest(), sort_keys=True))
        return 0
    if not args.record or args.selftest:
        parser.error("supply one declared observation record or --selftest")
    try:
        with Path(args.record).open(encoding="utf-8-sig") as f:
            output = review(json.load(f, object_pairs_hook=unique_keys))
    except (OSError, UnicodeError, ValueError):
        output = review(None)
    print(json.dumps(output, sort_keys=True))
    return {"consistent_declared_pair_only":0,"stop_review":1,
            "invalid":2,"insufficient":2}[output["status"]]


if __name__ == "__main__":
    raise SystemExit(main())
