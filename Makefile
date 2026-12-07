# パイプの途中（kustomize など）の失敗も検出する
SHELL := /bin/bash
.SHELLFLAGS := -o pipefail -c

.PHONY: build test fuzz vuln demo docker k8s-validate k8s-demo clean

build:
	CGO_ENABLED=0 go build -trimpath -o bin/ ./cmd/...

test:
	go vet ./...
	go test -race -cover ./...

fuzz:
	go test ./internal/token -run '^$$' -fuzz FuzzVerify -fuzztime 60s

vuln:
	go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 ./...

demo:
	./scripts/demo.sh

docker:
	docker build -t kagi:local .

# Kubernetes マニフェストを組み立てて、スキーマ検証する（クラスタ不要）。
# kind 用の構成は証明書ファイルが必要なので、検証用のダミーを一時的に置く。
KUBECONFORM = go run github.com/yannh/kubeconform/cmd/kubeconform@v0.8.0
KIND_GEN = deploy/k8s/overlays/kind/.generated
k8s-validate:
	kubectl kustomize deploy/k8s/base | $(KUBECONFORM) -strict -summary -
	@if [ -d $(KIND_GEN) ]; then \
		kubectl kustomize deploy/k8s/overlays/kind | $(KUBECONFORM) -strict -summary -; \
	else \
		mkdir -p $(KIND_GEN); \
		for f in broker.crt broker.key ca.crt passphrase upstream.crt upstream.key api-key yata.crt yata.key intruder.crt intruder.key; do echo dummy > $(KIND_GEN)/$$f; done; \
		kubectl kustomize deploy/k8s/overlays/kind | $(KUBECONFORM) -strict -summary -; rc=$$?; \
		rm -rf $(KIND_GEN); exit $$rc; \
	fi

k8s-demo:
	./scripts/k8s-demo.sh

clean:
	rm -rf bin
