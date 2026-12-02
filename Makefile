.PHONY: venv test train evaluate serve demo cluster calico build deploy falco coredns-fix dns-check verify-signing kyverno attacks scan down
PY=PYTHONPATH=src .venv/bin/python
venv:      ; python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
test:      ; $(PY) -m pytest -q tests
train:     ; $(PY) -m kubesentinel train --source sim
evaluate:  ; $(PY) -m kubesentinel evaluate
serve:     ; KS_WINDOW_S=5 $(PY) -m kubesentinel serve          # http://localhost:8080
demo:      ; $(PY) -m kubesentinel demo --rounds 24 --interval 5  # run in a 2nd terminal

# ---------- real cluster ----------
cluster:   ; kind create cluster --name ks --config k8s/kind-config.yaml
calico:    ; kubectl apply -f https://raw.githubusercontent.com/projectcalico/calico/v3.33.0/manifests/calico.yaml && kubectl -n kube-system rollout status ds/calico-node
build:     ; docker build -t kubesentinel:dev . && kind load docker-image kubesentinel:dev --name ks
deploy:    ; kubectl apply -f k8s/00-namespaces.yaml && \
             kubectl -n ks-system create secret generic ks-token --from-literal=token=$$(openssl rand -hex 24) --dry-run=client -o yaml | kubectl apply -f - && \
             kubectl apply -f k8s/10-victim-app.yaml -f k8s/20-quarantine-netpol.yaml && \
             kubectl apply -f k8s/30-detector.yaml
falco:     ; helm repo add falcosecurity https://falcosecurity.github.io/charts && helm repo update && \
             T=$$(kubectl -n ks-system get secret ks-token -o jsonpath='{.data.token}' | base64 -d) && \
             sed "s/__TOKEN__/$$T/" falco/values.yaml | helm upgrade --install falco falcosecurity/falco -n falco --create-namespace -f -
kyverno:   ; helm repo add kyverno https://kyverno.github.io/kyverno && helm upgrade --install kyverno kyverno/kyverno -n kyverno --create-namespace && kubectl apply -f k8s/40-kyverno-policies.yaml
attacks:   ; ./attacks/run_all.sh
dash:      ; while true; do kubectl -n ks-system port-forward svc/ks-detector 8099:8080; echo "reconnecting..."; sleep 1; done
scan:      ; checkov -d k8s --framework kubernetes ; trivy config k8s
down:      ; kind delete cluster --name ks

# ---------- cluster fixes and supply-chain checks ----------
# kind pods time out resolving external names when CoreDNS forwards to the WSL resolver.
# Run once after `make calico`. Idempotent.
coredns-fix: ; kubectl -n kube-system get cm coredns -o yaml | sed 's|forward \. /etc/resolv.conf|forward . 1.1.1.1 8.8.8.8|' | kubectl apply -f - && kubectl -n kube-system rollout restart deploy/coredns && kubectl -n kube-system rollout status deploy/coredns
# Pods must resolve these before Kyverno can verify signatures. Check the output by eye.
dns-check: ; kubectl run dnscheck -n default --rm -i --restart=Never --image=busybox:1.36 -- sh -c 'nslookup ghcr.io; nslookup pkg-containers.githubusercontent.com; nslookup rekor.sigstore.dev; nslookup tuf-repo-cdn.sigstore.dev'
# Usage: make verify-signing DIGEST=sha256:...   (digest of an image signed by CI)
verify-signing: ; test -n "$(DIGEST)" || { echo "usage: make verify-signing DIGEST=sha256:..."; exit 1; }; \
  kubectl -n ks-demo delete pod unsigned-test signed-test --ignore-not-found >/dev/null; \
  echo "--- unsigned image must be DENIED ---"; \
  kubectl -n ks-demo run unsigned-test --image=nginxinc/nginx-unprivileged:1.27-alpine --labels=ks-signed-only=true 2>&1 | grep -q 'no signatures found' && echo "PASS: unsigned denied" || echo "FAIL: unsigned was not denied for the expected reason"; \
  echo "--- signed image must be ADMITTED ---"; \
  kubectl -n ks-demo run signed-test --image="ghcr.io/amir-abdaoui/kubesentinel@$(DIGEST)" --labels=ks-signed-only=true --command -- sleep 600 >/dev/null 2>&1 && kubectl -n ks-demo wait --for=condition=Ready pod/signed-test --timeout=120s >/dev/null && echo "PASS: signed admitted and running" || echo "FAIL: signed image was not admitted"; \
  kubectl -n ks-demo delete pod unsigned-test signed-test --ignore-not-found >/dev/null
