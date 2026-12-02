#!/usr/bin/env python3
"""Enforce-mode containment test (REAL cluster). Per repetition:
 baseline reachability -> reverse-shell attack -> time until pod is labelled (t_label) -> time until the
 network is really cut (t_cut) -> evidence snapshot + SHA-256 verification -> release -> reachability restored.
Requires KS_RESPONSE=enforce in the detector. Usage: python scripts/containment_test.py --reps 5"""
import argparse, json, statistics, subprocess, time

NS, SEL = "ks-demo", "app=victim-web"
VERIFY = r'''
import os, json, hashlib
base = "/app/evidence"
dirs = sorted((os.path.getmtime(os.path.join(base, d)), d) for d in os.listdir(base) if os.path.isdir(os.path.join(base, d)))
if not dirs:
    print(json.dumps({"dirs": 0})); raise SystemExit
d = os.path.join(base, dirs[-1][1])
m = json.load(open(os.path.join(d, "MANIFEST.sha256.json")))
ok = all(hashlib.sha256(open(os.path.join(d, f), "rb").read()).hexdigest() == h for f, h in m.items())
print(json.dumps({"dirs": len(dirs), "files": sorted(m), "hashes_ok": ok}))
'''
LAST = "import json,urllib.request;a=json.load(urllib.request.urlopen('http://localhost:8080/api/alerts?limit=1'));print(json.dumps(a[0] if a else {}))"


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def attacker():
    return run(["docker", "inspect", "-f", "{{.NetworkSettings.Networks.kind.IPAddress}}", "ks-attacker"]).stdout.strip()


def reachable(ip):
    r = run(["kubectl", "-n", NS, "exec", "deploy/victim-web", "--", "nc", "-z", "-w1", ip, "443"])
    return r.returncode == 0


def labelled():
    r = run(["kubectl", "-n", NS, "get", "pod", "-l", SEL, "-o", "jsonpath={.items[0].metadata.labels.ks-quarantine}"])
    return r.stdout.strip() == "true"


def detector(code):
    r = run(["kubectl", "-n", "ks-system", "exec", "deploy/ks-detector", "--", "python", "-c", code])
    try:
        return json.loads(r.stdout)
    except Exception:
        return {"error": (r.stderr or r.stdout)[:200]}


def one(ip, rep, timeout=90):
    res = {"rep": rep}
    run(["kubectl", "-n", NS, "label", "pod", "-l", SEL, "ks-quarantine-"])
    time.sleep(3)
    res["baseline_reachable"] = reachable(ip)
    if not res["baseline_reachable"]:
        res["error"] = "attacker unreachable before the attack"
        return res
    res["evid_before"] = detector(VERIFY).get("dirs", 0)
    t0 = time.time()
    atk = subprocess.Popen(["attacks/reverse_shell.sh"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    while time.time() - t0 < timeout and not labelled():
        time.sleep(0.3)
    res["t_label_s"] = round(time.time() - t0, 2) if labelled() else None
    if res["t_label_s"] is not None:
        while time.time() - t0 < timeout and reachable(ip):
            time.sleep(0.4)
        res["t_cut_s"] = round(time.time() - t0, 2) if not reachable(ip) else None
    atk.wait()
    time.sleep(3)
    res["evidence"] = detector(VERIFY)
    res["evidence_new"] = res["evidence"].get("dirs", 0) > res["evid_before"]
    res["detector_alert"] = {k: v for k, v in detector(LAST).items() if k in ("severity", "label", "time_to_contain_s", "actions")}
    run(["kubectl", "-n", NS, "label", "pod", "-l", SEL, "ks-quarantine-"])
    time.sleep(4)
    res["restored"] = reachable(ip)
    return res


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--reps", type=int, default=5); ap.add_argument("--gap", type=int, default=130)
    a = ap.parse_args()
    ip = attacker(); out = []
    for i in range(a.reps):
        print(f"[{i + 1}/{a.reps}] ...", flush=True)
        out.append(one(ip, i)); print("   ", {k: out[-1].get(k) for k in ("t_label_s", "t_cut_s", "restored")}, flush=True)
        json.dump(out, open("data/containment_raw.json", "w"), indent=1)
        if i < a.reps - 1:
            time.sleep(a.gap)           # responder cooldown is 120 s per pod
    ok = [r for r in out if r.get("t_cut_s") is not None]
    f = lambda k: [r[k] for r in out if r.get(k) is not None]
    L = ["# Containment test (REAL cluster, enforce mode)", "", f"repetitions: {len(out)}", "",
         f"- pod labelled by the responder: {len(f('t_label_s'))}/{len(out)}",
         f"- network really cut (nc to attacker fails): {len(ok)}/{len(out)}",
         f"- NEW evidence snapshot with all SHA-256 hashes verified: {sum(1 for r in out if r.get('evidence_new') and r.get('evidence', {}).get('hashes_ok'))}/{len(out)}",
         f"- reachability restored after release: {sum(1 for r in out if r.get('restored'))}/{len(out)}"]
    if f("t_label_s"):
        L += [f"- time attack start -> pod labelled: median {statistics.median(f('t_label_s')):.1f}s, max {max(f('t_label_s')):.1f}s"]
    if f("t_cut_s"):
        L += [f"- time attack start -> network cut: median {statistics.median(f('t_cut_s')):.1f}s, max {max(f('t_cut_s')):.1f}s"]
    L += ["", "Scenario: reverse shell (shell + external connection). The pod is released manually after each run."]
    open("docs/CONTAINMENT.md", "w").write("\n".join(L) + "\n"); print("\n".join(L))


if __name__ == "__main__":
    main()
