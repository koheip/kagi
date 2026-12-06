# grockbot への指示：kagi の Kubernetes 対応（PR #1）の確認とマージ

## 対象
- リポジトリ: https://github.com/koheip/kagi
- プルリクエスト: https://github.com/koheip/kagi/pull/1 （ブランチ: feat/kubernetes）
- 内容: Kustomize 構成（deploy/k8s/）、kind 用デモ（scripts/k8s-demo.sh）、kagid の -policy-watch（ポリシーの無停止更新）

## やること
1. feat/kubernetes ブランチを取得する
   ```bash
   git clone https://github.com/koheip/kagi && cd kagi && git checkout feat/kubernetes
   ```

2. 必要なツールを用意する（Windows の場合は WSL2 の Ubuntu の中で作業する）
   - Docker（Docker Desktop など。起動しておく）
   - kind
   - kubectl
   - Go（go.mod に書かれたバージョン以上）
   - openssl, curl

3. 次を順番に実行する
   ```bash
   make test
   make k8s-validate
   ./scripts/demo.sh
   ./scripts/k8s-demo.sh
   ```

4. ./scripts/k8s-demo.sh の出力で、次がすべて確認できれば合格
   - kagid-0、mock-upstream、agent-yata、agent-intruder、outsider の Pod がすべて Running / Ready になる
   - 管理者による API キー登録で「ok」が出る
   - agent-yata がトークンを取得でき、チャットの代理呼び出しでモック応答（200）が返る
   - debug/headers のレスポンスで、キーが「Bearer ****」のように伏字になっている
   - agent-intruder がトークンを使うと 401 になる
   - outsider は「接続できない → OK」と表示される（NetworkPolicy が効いている）
   - ConfigMap 書き換え後に kagid のログに "policy reloaded" が出て、「Pod は再起動していない」と表示され、外したエンドポイントが 403 になる
   - 「audit log OK: … chain intact」が表示される
   - 最後に「デモ完了」と表示される

5. 合格した場合
   - PR #1 に、実行した環境（OS、kind・kubectl・Docker のバージョン）と結果の要約をコメントで書く
   - GitHub Actions の CI がすべて緑であることを確認してから、PR #1 を「Squash and merge」でマージする
   - 片付け: kind delete cluster --name kagi

6. 不合格の場合
   - 原因を調べ、同じ feat/kubernetes ブランチで修正してプッシュし、手順3からやり直す
   - 環境の問題（ツール未インストール、kind が起動しない等）なのか、PR の中身の問題なのかを区別して報告する
   - outsider が接続できてしまう場合は、まず使っている CNI が NetworkPolicy に対応しているか確認する（kind の標準 CNI で効かない場合は、その旨を報告する）
   - 直せない場合はマージせず、エラーの全文と試したことを PR #1 にコメントで残す

## 守ること（重要）
- セキュリティ設定を弱めて通すのは禁止。具体的には次をしないこと:
  -pq-only を外す / NetworkPolicy を消す・緩める / securityContext（非root・読み取り専用ルートFS・ケーパビリティ削除）を外す / Pod Security の restricted を下げる / レプリカを2以上にする
- -dev-allow-private-upstreams と -dev-upstream-ca は kind 用（overlays/kind）だけに置き、base には入れない
- deploy/k8s/overlays/kind/.generated/（証明書・鍵・パスフレーズ）は絶対にコミットしない
- 本物の API キーは使わない（デモはダミーキー sk-demo-… で完結する）
- デモ用 curl イメージは curlimages/curl:8.17.0 のままにする（古い版は耐量子暗号の鍵交換に非対応で接続できない）
- コンテナイメージの公開（ghcr.io へのプッシュ）はこの作業ではしない

## 報告してほしいこと
- 合格か不合格か
- 実行環境（OS、各ツールのバージョン）
- 修正した場合は、その内容とコミットのリンク
- マージした場合は、マージ後の main のコミットのリンク
