#!/usr/bin/env python3
"""Build site/data/replay.json from the real KubeSentinel benchmark and containment runs.

Usage (defaults follow the repository layout):
  python3 site/scripts/export_replay.py [benchmark_raw.json] [containment_raw.json] [out.json]

Detection follows the benchmark rule: an attack run counts as detected when an alert lands
between (t0 - 1 s) and (t1 + 30 s). Time-to-detect is measured from the attack start (t0).
"""
import json
import math
import statistics as st
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_BENCH = ROOT / "data" / "benchmark_raw.json"
DEFAULT_CONTAINMENT = ROOT / "data" / "containment_raw.json"
DEFAULT_OUT = Path(__file__).resolve().parents[1] / "data" / "replay.json"

# Scenario metadata. Order of "expected" is the primary technique first; "expected" lists every
# ATT&CK id the detector may legitimately emit for that scenario (see src/kubesentinel/mitre.py).
SCENARIOS = [
    ("reverse_shell", "Reverse shell", ["T1059.004", "T1071"], "Shell in the pod with an outbound C2 connection"),
    ("reverse_shell_nosh", "Reverse shell, no shell binary", ["T1059.004", "T1071"], "Same channel, no interactive shell process"),
    ("cryptominer", "Cryptominer", ["T1496"], "Mining binary talking to a pool port"),
    ("credential_theft", "Credential theft", ["T1552.007", "T1552.001"], "Reads the service-account token and secrets"),
    ("container_escape", "Container escape", ["T1611"], "Namespace tools and writes to host-sensitive paths"),
    ("exfiltration", "Exfiltration", ["T1041"], "Bulk outbound transfer with a shell present"),
    ("exfiltration_nosh", "Exfiltration, no shell", ["T1041", "T1071"], "Bulk outbound transfer, no shell"),
    ("stealth_c2", "Stealthy C2 beaconing", ["T1071"], "Low-rate beacon with a shell present"),
    ("stealth_c2_nosh", "Stealthy C2, no shell", ["T1071"], "Low-rate beacon, no shell"),
]

# Covered techniques as emitted by mitre.py: id -> (name, tactic, CWE).
TECHNIQUES = [
    ("T1059.004", "Unix Shell", "Execution", "CWE-78"),
    ("T1611", "Escape to Host", "Privilege Escalation", "CWE-250"),
    ("T1552.007", "Container API", "Credential Access", "CWE-522"),
    ("T1496", "Resource Hijacking", "Impact", "CWE-400"),
    ("T1041", "Exfiltration Over C2 Channel", "Exfiltration", "CWE-200"),
    ("T1071", "Application Layer Protocol", "Command and Control", "CWE-923"),
    ("T1609", "Container Administration Command", "Execution", "CWE-78"),
]
# Tactics the detector does not cover yet. Shown on the site so the gap stays visible.
UNCOVERED_TACTICS = ["Initial Access", "Persistence", "Defense Evasion", "Discovery", "Lateral Movement", "Collection"]

# Offline held-out evaluation of the signature rules and hybrid model (carried over from the previous site).
OFFLINE_FALSE_ALARMS = [["Signature rules", 33.1, "39 of 118"], ["Isolation Forest", 0, "0 of 118"], ["Hybrid", 0, "0 of 118"]]


def nearest_rank(values, pct):
    ordered = sorted(values)
    return round(ordered[max(math.ceil(pct * len(ordered)) - 1, 0)], 2)


def hits_for(run, alerts):
    return [a for a in alerts if run["t0"] - 1 <= a["ts"] <= run["t1"] + 30]


def matches(alert, expected):
    technique = alert.get("technique") or ""
    return any(tid in technique for tid in expected)


def pick_representative(runs_with_hits, expected):
    """First detected run whose alert carries the expected label; falls back to the first hit."""
    for run, hits in runs_with_hits:
        labelled = [h for h in hits if matches(h, expected)]
        if labelled:
            return run, min(labelled, key=lambda h: h["ts"])
    run, hits = runs_with_hits[0]
    return run, min(hits, key=lambda h: h["ts"])


def build_scenario(key, name, expected, description, runs, alerts):
    rows = [(r, hits_for(r, alerts)) for r in runs]
    detected = [(r, h) for r, h in rows if h]
    first_hits = [min(h, key=lambda x: x["ts"]) for _, h in detected]
    ttds = [first["ts"] - r["t0"] for (r, _), first in zip(detected, first_hits)]
    first_hit_scores = [first["score"] for first in first_hits]
    labelled = sum(any(matches(x, expected) for x in h) for _, h in rows)
    high = sum(any(x.get("severity") == "high" for x in h) for _, h in rows)
    rep_run, rep = pick_representative(detected, expected) if detected else (runs[0], None)
    scenario = {
        "key": key,
        "name": name,
        "description": description,
        "expected": expected,
        "runs": len(runs),
        "detected": len(detected),
        "labelled": labelled,
        "high_severity": high,
        "ttd_p50": nearest_rank(ttds, 0.5) if ttds else None,
        "ttd_p95": nearest_rank(ttds, 0.95) if ttds else None,
        "score_median": round(st.median(first_hit_scores), 3) if detected else None,
        "threshold": rep["threshold"] if rep else None,
        "representative": None,
    }
    if rep:
        scenario["representative"] = {
            "run": rep_run["rep"],
            "label": rep["label"],
            "technique": rep["technique"],
            "tactic": rep["tactic"],
            "cwe": rep["cwe"],
            "severity": rep["severity"],
            "score": rep["score"],
            "ttd": round(rep["ts"] - rep_run["t0"], 2),
            "rules": rep.get("rules", []),
            "procs": rep.get("procs", []),
            "ports": rep.get("ports", []),
            "vector": rep["vector"],
            "deviations": [
                {"feature": d["feature"], "value": d["value"], "baseline_mean": d["baseline_mean"], "z": d["z"]}
                for d in rep.get("deviations", [])
            ],
        }
    return scenario


def build_techniques(scenarios):
    out = []
    for tid, name, tactic, cwe in TECHNIQUES:
        primary = [s for s in scenarios if s["expected"][0] == tid]
        member = [s["key"] for s in scenarios if tid in s["expected"]]
        runs = sum(s["runs"] for s in primary)
        out.append({
            "id": tid,
            "name": name,
            "tactic": tactic,
            "cwe": cwe,
            "scenarios": member,
            "runs": runs,
            "detected": sum(s["detected"] for s in primary),
            "labelled": sum(s["labelled"] for s in primary),
            "high_severity": sum(s["high_severity"] for s in primary),
            "ttd_p50": round(st.median([s["ttd_p50"] for s in primary]), 2) if primary else None,
        })
    return out


def build_containment(rows):
    labels = [r["t_label_s"] for r in rows if r.get("t_label_s") is not None]
    cuts = [r["t_cut_s"] for r in rows if r.get("t_cut_s") is not None]
    return {
        "scenario": "reverse_shell",
        "runs": len(rows),
        "labelled": len(labels),
        "cut": len(cuts),
        "evidence_verified": sum(bool(r.get("evidence", {}).get("hashes_ok")) for r in rows),
        "label_median_s": round(st.median(labels), 2) if labels else None,
        "cut_median_s": round(st.median(cuts), 2) if cuts else None,
        "cut_offset_median_s": round(st.median([c - l for c, l in zip(cuts, labels)]), 2) if labels and cuts else None,
    }


def main():
    bench_path = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_BENCH
    contain_path = Path(sys.argv[2]) if len(sys.argv) > 2 else DEFAULT_CONTAINMENT
    out_path = Path(sys.argv[3]) if len(sys.argv) > 3 else DEFAULT_OUT

    raw = json.load(open(bench_path))
    alerts, attack_runs, benign = raw["alerts"], raw["attack_runs"], raw["benign"]

    scenarios = []
    for key, name, expected, description in SCENARIOS:
        runs = [r for r in attack_runs if r["attack"] == key]
        scenarios.append(build_scenario(key, name, expected, description, runs, alerts))

    benign_alerts = [a for a in alerts if benign["t0"] <= a["ts"] <= benign["t1"]]
    minutes = (benign["t1"] - benign["t0"]) / 60
    benign_technique_ids = Counter(a.get("technique", "-").split()[0] for a in benign_alerts)

    containment = build_containment(json.load(open(contain_path)))
    total_runs = sum(s["runs"] for s in scenarios)
    total_detected = sum(s["detected"] for s in scenarios)

    data = {
        "meta": {
            "source": bench_path.name,
            "seed": raw["meta"].get("seed"),
            "reps_per_scenario": raw["meta"].get("reps"),
            "attack_runs": total_runs,
            "detected_runs": total_detected,
            "labelled_runs": sum(s["labelled"] for s in scenarios),
            "high_severity_runs": sum(s["high_severity"] for s in scenarios),
            "window_s": 10,
            "threshold": round(st.median(s["threshold"] for s in scenarios if s["threshold"] is not None), 3),
            "cluster": "two-node Kubernetes cluster, Falco eBPF telemetry",
        },
        "scenarios": scenarios,
        "techniques": build_techniques(scenarios),
        "tactics": ["Execution", "Privilege Escalation", "Credential Access", "Impact", "Exfiltration", "Command and Control"],
        "uncovered_tactics": UNCOVERED_TACTICS,
        "benign": {
            "minutes": round(minutes, 1),
            "alerts": len(benign_alerts),
            "high": sum(a.get("severity") == "high" for a in benign_alerts),
            "per_hour": round(len(benign_alerts) / (minutes / 60), 1),
            "labels": dict(Counter(a["label"] for a in benign_alerts)),
            "techniques": dict(benign_technique_ids),
        },
        "containment": containment,
        "offline_false_alarms": OFFLINE_FALSE_ALARMS,
    }

    out_path.parent.mkdir(parents=True, exist_ok=True)
    json.dump(data, open(out_path, "w"), indent=1)
    print(f"wrote {out_path} : {total_detected}/{total_runs} detected, {data['meta']['labelled_runs']} labelled, "
          f"{data['meta']['high_severity_runs']} high severity, benign {data['benign']['alerts']} alerts")


if __name__ == "__main__":
    main()
