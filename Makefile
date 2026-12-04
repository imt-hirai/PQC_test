# PQC Login Demo 用 Makefile
# 使い方: make help

export UID := $(shell id -u)
export GID := $(shell id -g)
COMPOSE ?= docker compose

.PHONY: help up start stop down restart logs ps run test clean

help: ## コマンド一覧を表示
	@grep -E '^[a-z]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  make %-8s %s\n", $$1, $$2}'

up: start ## 起動 (start の別名)

start: ## ビルドしてバックグラウンドで起動 (https://localhost:9443)
	@mkdir -p data
	$(COMPOSE) up --build -d
	@echo ""
	@echo "起動しました: https://localhost:9443/  (HTTP: http://localhost:9080/ -> HTTPSへ転送)"
	@echo "ログ確認: make logs / 停止: make stop"

stop: ## 停止 (コンテナを削除。data/ の公開鍵データは残る)
	$(COMPOSE) down

down: stop ## 停止 (stop の別名)

restart: stop start ## 再起動

logs: ## ログを表示 (Ctrl+C で終了)
	$(COMPOSE) logs -f

ps: ## 状態を表示
	$(COMPOSE) ps

run: ## Dockerを使わずGoで直接起動 (Go 1.27以上が必要。WASMは未生成なのでブラウザ操作は不可)
	go run .

test: ## テスト実行 (Go 1.27以上が必要)
	go test -count=1 ./...

clean: stop ## 停止し、pq_users.json と証明書を削除
	rm -f data/pq_users.json data/pq_users.json.tmp
	rm -rf data/certs
