# Containment test (REAL cluster, enforce mode)

repetitions: 5

- pod labelled by the responder: 5/5
- network really cut (nc to attacker fails): 5/5
- NEW evidence snapshot with all SHA-256 hashes verified: 5/5
- reachability restored after release: 5/5
- time attack start -> pod labelled: median 4.0s, max 4.1s
- time attack start -> network cut: median 6.7s, max 6.9s

Scenario: reverse shell (shell + external connection). The pod is released manually after each run.

## Notes and limitations
- An earlier 5-repetition run started within the responder's 120 s per-pod cooldown of a previous test and contained 4/5. The skipped containment is the cooldown guard in `responder.py`, not a missed detection (6 high alerts for 6 attack runs; the skip itself was not logged). After waiting longer than the cooldown the run gave 5/5. Across all 11 attack runs of this session, 10 were contained and 1 was skipped by the cooldown.
- Time to cut is about 2.7 s after time to label (median), the delay before the quarantine NetworkPolicy takes effect.
- One scenario (reverse shell), one victim pod, n=5: this shows the mechanism and the latency range. It is not a detection rate and says nothing about false quarantines.
- Evidence is stored in an emptyDir and is lost on detector restart; it is verified right after capture.
