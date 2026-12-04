# PQC Login Demo (ML-DSA チャレンジ署名ログイン)

パスワードから**ポスト量子署名 ML-DSA (FIPS 204)** の鍵を作り、サーバーが出したチャレンジに署名してログインするデモです。
通信は PQハイブリッド鍵交換 (X25519MLKEM768) の TLS 1.3 です。

- **鍵交換 (通信路)**: X25519MLKEM768 のみ許可 (PQ専用)
- **ログイン認証**: ML-DSA-65 の署名。パスワードも秘密鍵もサーバーに送らない
- 画面は3つ: アカウント作成 / ログイン / ログイン後 (ログアウトあり)。ログイン後に**鍵・署名のサイズ**を表示

## 起動・停止 (make)

Go 1.27 の標準ライブラリ `crypto/mldsa` を使うため、Docker 内の `golang:1.27` でビルドします (初回はイメージ取得に時間がかかります)。

```bash
cd PQC_test    # このリポジトリのルート (Makefile と docker-compose.yml がある場所)
make start     # ビルドしてバックグラウンド起動 (別名: make up)
make stop      # 停止 (別名: make down)。data/ の公開鍵データは残る
make restart   # 再起動
make logs      # ログ表示 (Ctrl+C で終了)
make ps        # 状態確認
make test      # テスト実行 (ローカルに Go 1.27+ が必要)
make clean     # 停止 + pq_users.json と証明書を削除
make help      # コマンド一覧
```

起動時のエラーを画面で確認したいときは、`-d` なしで実行します。

```bash
UID=$(id -u) GID=$(id -g) docker compose up --build
```

起動後のURL:

- https://localhost:9443/ (自己署名証明書のため初回は警告を承認。PQ対応ブラウザ必須: Chrome/Edge 131+, Firefox 132+, Safari 26+)
- http://localhost:9080/ (HTTPSへリダイレクト)

保存データは `data/pq_users.json` (ユーザー名・salt・公開鍵のみ) です。

## 仕組み

```
[ブラウザ]                                           [サーバー]
 パスワード
   │ PBKDF2-SHA256 (60万回, ユーザーごとのランダムsalt)
   ▼
 32バイトのシード ──(WASM: Goのcrypto/mldsa)──▶ ML-DSA 鍵ペア
 
 登録:   公開鍵 + salt ───────────────────────────▶ data/pq_users.json に保存
 ログイン: ① ユーザー名 ──────────────────────────▶ salt と nonce(チャレンジ) を返す
          ② salt でシード再導出 → nonce に ML-DSA 署名
             署名 ───────────────────────────────▶ 公開鍵で検証 → OKならセッション発行
```

- サーバーに保存されるのは **公開鍵とsaltだけ**です (`data/pq_users.json`)。パスワードは送信も保存もされません。
- ブラウザ内の処理は、サーバーと同じ Go コード (`internal/pq`) を WebAssembly にして実行しています。
- チャレンジは1分で失効し、1回しか使えません (リプレイ対策)。署名対象はユーザー名とnonceに束縛し、用途ごとのコンテキスト文字列も付けています。
- 存在しないユーザー名でもsaltとチャレンジを返し、ユーザーの有無を判別しにくくしています。

### 鍵・署名のサイズ (ML-DSA-65)

| | Ed25519 (参考) | ML-DSA-65 |
|---|---|---|
| 公開鍵 | 32 B | 1,952 B |
| 署名 | 64 B | 3,309 B |

ログイン後の画面にも同じ値が表示されます。サイズを変えたい場合は `internal/pq/pq.go` の `Params()` を
`mldsa.MLDSA44()` (公開鍵1,312 B / 署名2,420 B) や `mldsa.MLDSA87()` (2,592 B / 4,627 B) に変えてください。

## 注意点・限界 (デモです)

- **公開鍵からパスワードを総当たりされる余地があります。** 鍵はパスワードから決まるため、`pq_users.json` が漏れると
  オフラインで推測できます。PBKDF2 60万回とユーザーごとのsaltで遅くしていますが、強いパスワードが前提です。
  これを根本的に避ける仕組みが PAKE (OPAQUE など) で、PQ版は研究・標準化の途上です。
- **TLS のサーバー証明書の署名は従来の ECDSA** です (自己署名)。ここはPQ化されていません。
- ブラウザ側のパスワード→シード導出は WebCrypto の PBKDF2 を使っています (WASM内で回すと遅いため)。
- セッションはメモリ保持なので、再起動するとログアウトされます。レート制限などは入れていません。
- `crypto/mldsa` は Go 1.27 の標準ライブラリです。Go 1.26 以前では使えません。

## 構成

```
Makefile               起動・停止などのコマンド
main.go                サーバー (PQ専用TLS / API / JSON保存 / セッション)
internal/pq/pq.go      ML-DSA の鍵生成・署名・検証 (サーバーとWASMで共有)
wasm/main.go           ブラウザで動くWASM (pqInfo / pqPublicKey / pqSign を公開)
web/                   HTML / CSS / JS (pq.wasm と wasm_exec.js はDockerビルド時に生成)
main_test.go           登録→チャレンジ署名ログイン→リプレイ拒否 などのテスト
Dockerfile, docker-compose.yml
data/                  pq_users.json と証明書 (実行時生成)
```

## テスト

```bash
go test ./...    # Go 1.27 が必要
```
