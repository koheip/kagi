#!/usr/bin/env bash
# kagi を Kubernetes（ローカルの kind クラスタ）で動かすデモ。
#   1. kind クラスタを作成し、イメージをビルドして読み込む
#   2. CA と証明書を発行し、Secret として渡す（Gitには入れない）
#   3. kagid（StatefulSet）・モック上流・デモ用エージェントPodをデプロイ
#   4. 管理者が port-forward 経由で API キーを登録
#   5. エージェントPodからトークン取得 → 代理呼び出し
#   6. NetworkPolicy・証明書バインドで防がれることを確認
#   7. ConfigMap を書き換えると、Podを再起動せずにポリシーが再読み込みされる
#   8. 監査ログのハッシュチェーンを Pod の中で検証
#
# 必要なもの: docker, kind, kubectl, go
# 片付け:     kind delete cluster --name kagi
set -euo pipefail
cd "$(dirname "$0")/.."

CLUSTER=${KAGI_KIND_CLUSTER:-kagi}
NS=kagi
OVERLAY=deploy/k8s/overlays/kind
GEN=$OVERLAY/.generated
API_KEY=sk-demo-1234567890abcdef

for c in docker kind kubectl go; do
  command -v "$c" >/dev/null || { echo "$c が見つかりません"; exit 1; }
done

step() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
k() { kubectl --context "kind-$CLUSTER" -n "$NS" "$@"; }

step "kind クラスタ '$CLUSTER' を用意"
kind get clusters 2>/dev/null | grep -qx "$CLUSTER" || kind create cluster --name "$CLUSTER" --wait 120s

step "イメージをビルドして kind に読み込む"
docker build -q -t kagi:local .
docker build -q --target mock-upstream -t kagi-mock-upstream:local .
kind load docker-image --name "$CLUSTER" kagi:local kagi-mock-upstream:local

step "CA と証明書を発行（$GEN、Gitには入れない）"
BIN=$(mktemp -d)
PF_PID=
trap 'rm -rf "$BIN"; [ -n "$PF_PID" ] && kill "$PF_PID" 2>/dev/null || true' EXIT
go build -o "$BIN" ./cmd/kagi-ca ./cmd/kagictl
if [ ! -f "$GEN/ca.crt" ]; then
  mkdir -p "$GEN" && chmod 700 "$GEN"
  "$BIN/kagi-ca" init  -dir "$GEN" >/dev/null
  "$BIN/kagi-ca" issue -dir "$GEN" -kind server -name broker \
    -hosts kagid,kagid.$NS,kagid.$NS.svc,kagid.$NS.svc.cluster.local,localhost,127.0.0.1 >/dev/null
  "$BIN/kagi-ca" issue -dir "$GEN" -kind server -name upstream \
    -hosts mock-upstream,mock-upstream.$NS,mock-upstream.$NS.svc,mock-upstream.$NS.svc.cluster.local >/dev/null
  "$BIN/kagi-ca" issue -dir "$GEN" -kind agent -name yata >/dev/null
  "$BIN/kagi-ca" issue -dir "$GEN" -kind agent -name intruder >/dev/null
  "$BIN/kagi-ca" issue -dir "$GEN" -kind admin -name ops >/dev/null
  openssl rand -base64 32 | tr -d '\n' > "$GEN/passphrase"
  printf '%s' "$API_KEY" > "$GEN/api-key"
  chmod 600 "$GEN"/*
fi

step "デプロイ（kubectl apply -k $OVERLAY）"
kubectl --context "kind-$CLUSTER" apply -k "$OVERLAY"
k rollout status statefulset/kagid --timeout=180s
k rollout status deployment/mock-upstream --timeout=180s
k wait --for=condition=Ready pod/agent-yata pod/agent-intruder pod/outsider --timeout=180s
k get pods -o wide

step "管理者が API キーを登録（port-forward 経由。キーは標準入力から）"
k port-forward svc/kagid 18443:8443 >/dev/null 2>&1 &
PF_PID=$!
for _ in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/18443) 2>/dev/null && break; sleep 0.2; done
printf '%s' "$API_KEY" | KAGI_URL=https://localhost:18443 \
  KAGI_CERT=$GEN/ops.crt KAGI_KEY=$GEN/ops.key KAGI_CA=$GEN/ca.crt "$BIN/kagictl" secret put openai-api-key

B=https://kagid.$NS.svc:8443
# agent POD [curl の引数...] : エージェントPodの中から mTLS で kagid を呼ぶ
agent() {
  local pod=$1; shift
  k exec "$pod" -- curl -s --max-time 5 --cacert /etc/agent/ca.crt \
    --cert /etc/agent/tls.crt --key /etc/agent/tls.key "$@"
}

step "エージェント yata（Pod）が短命トークンを取得"
TOKJSON=$(agent agent-yata -X POST $B/v1/token -d '{"upstream":"openai","ttl":"5m","purpose":"k8s-demo"}')
echo "$TOKJSON"
TOK=$(echo "$TOKJSON" | sed -E 's/.*"token":"([^"]+)".*/\1/')

step "kagid 経由で LLM API を呼ぶ（エージェントは本物のキーを知らない）"
agent agent-yata -X POST $B/v1/proxy/openai/v1/chat/completions -H "Authorization: Bearer $TOK" \
  -d '{"model":"gpt-demo","messages":[{"role":"user","content":"こんにちは"}]}'
echo

step "上流APIがキーをエコーしても、レスポンスから伏字化される"
agent agent-yata $B/v1/proxy/openai/v1/debug/headers -H "Authorization: Bearer $TOK"
echo

step "トークンを盗んだ別エージェント（intruder の証明書）が使う → 401"
agent agent-intruder -X POST $B/v1/proxy/openai/v1/chat/completions \
  -H "Authorization: Bearer $TOK" -w ' [%{http_code}]\n'

step "接続許可ラベルのないPod（正しい証明書を持っていても）→ NetworkPolicy で届かない"
if agent outsider -o /dev/null $B/v1/token; then
  echo "FAIL: NetworkPolicy が効いていません（CNI が NetworkPolicy に対応しているか確認）"; exit 1
else
  echo "接続できない（curl exit $?）→ OK"
fi

step "ConfigMap のポリシーを書き換える（debug/headers を許可リストから外す）"
sed '/debug\/headers/d; s/"\/v1\/chat\/completions" },/"\/v1\/chat\/completions" }/' "$OVERLAY/policy.json" > "$BIN/policy.json"
k create configmap kagid-policy --from-file=policy.json="$BIN/policy.json" --dry-run=client -o yaml | k apply -f -
echo "kubelet の反映と -policy-watch の検知を待っています（最大2分）..."
POD_UID=$(k get pod kagid-0 -o jsonpath='{.metadata.uid}')
for i in $(seq 60); do
  k logs kagid-0 | grep -q '"policy reloaded"' && break
  sleep 2
done
k logs kagid-0 | grep '"policy reloaded"' | tail -1
[ "$(k get pod kagid-0 -o jsonpath='{.metadata.uid}')" = "$POD_UID" ] && echo "（Pod は再起動していない）"
TOK=$(agent agent-yata -X POST $B/v1/token -d '{"upstream":"openai","ttl":"5m"}' | sed -E 's/.*"token":"([^"]+)".*/\1/')
echo "外したエンドポイントを呼ぶ → 403"
agent agent-yata $B/v1/proxy/openai/v1/debug/headers -H "Authorization: Bearer $TOK" -w ' [%{http_code}]\n'
echo "元に戻す"
kubectl --context "kind-$CLUSTER" apply -k "$OVERLAY" >/dev/null

step "監査ログのハッシュチェーンを Pod の中で検証（distroless なのでシェルなしで実行）"
k exec kagid-0 -- /usr/local/bin/kagid -vault /var/lib/kagi/vault.json -audit /var/lib/kagi/audit.log -verify-audit

step "メトリクス（ops ポート）"
k port-forward svc/kagid 19090:9090 >/dev/null 2>&1 &
MPID=$!
sleep 2
curl -s http://127.0.0.1:19090/metrics || true
kill $MPID 2>/dev/null || true

echo
echo "デモ完了。片付け: kind delete cluster --name $CLUSTER"
