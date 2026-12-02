
---

## UPDATE 2026-12-02 (supply chain done, detection chain re-verified)

- [x] CI green: builds image, pushes to GHCR, signs the digest keylessly (GitHub OIDC), verifies in CI. Fix was the LABEL linking the package to the repo.
- [x] Local `cosign verify` OK (output in docs/SUPPLYCHAIN_verify.txt). Signature is stored as an OCI referrer (cosign v3).
- [x] Kyverno chart 3.10.0 (app v1.20.0) installed. v1.20 rejects legacy ClusterPolicy; the working policy is `policies.kyverno.io/v1` ImageValidatingPolicy (k8s/41-verify-signed-images.yaml), scoped to pods in ks-demo labeled ks-signed-only=true, trusting only ci.yml@refs/heads/main.
- [x] Tests (docs/SUPPLYCHAIN.md): unsigned nginx DENIED (no signatures found), signed GHCR digest ADMITTED and Running.
- [x] Fixed pod DNS timeouts: CoreDNS patched to `forward . 1.1.1.1 8.8.8.8` (was /etc/resolv.conf). NOT in a script yet, so recreating the kind cluster loses it.
- [x] Detection chain re-verified: sidekick 204, windows_scanned > 0. The token/image mismatch hypothesis was WRONG (sidekick was already OK); detector restarted anyway.
- [x] Smoke test: attacks/run_all.sh gave 6/6 high alerts with correct labels, detect/dry-run, no quarantine.
- Limits to state honestly: the policy is opt-in (label + ks-demo only); trusts one workflow identity; failurePolicy Fail blocks labeled pods if Kyverno/registry access fails.
- Next: enforce-mode containment test, then CoreDNS fix into setup script, then the remaining items in section 02.
