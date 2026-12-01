# Containment test (REAL cluster, enforce mode)

repetitions: 5

- pod labelled by the responder: 4/5
- network really cut (nc to attacker fails): 4/5
- evidence snapshot with all SHA-256 hashes verified: 5/5
- reachability restored after release: 5/5
- time attack start -> pod labelled: median 4.2s, max 5.0s
- time attack start -> network cut: median 6.9s, max 7.8s

Scenario: reverse shell (shell + external connection). The pod is released manually after each run.
