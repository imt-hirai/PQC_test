# Go 1.27 以降: 標準ライブラリに crypto/mldsa (ML-DSA, FIPS 204) が入っている
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY internal ./internal
COPY wasm ./wasm
COPY main.go ./
# サーバー本体
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /pq-server .
# ブラウザ用 WASM (同じ internal/pq を使う) と Go 付属の wasm_exec.js
RUN mkdir -p /web \
 && GOOS=js GOARCH=wasm go build -trimpath -ldflags="-s -w" -o /web/pq.wasm ./wasm \
 && cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" /web/wasm_exec.js
# 静的ファイル (ホスト側の権限が 600 でも別UIDのコンテナから読めるようにする)
COPY web /web
RUN chmod -R a+rX /web && chmod 755 /pq-server

FROM gcr.io/distroless/static-debian12:nonroot
WORKDIR /app
COPY --from=build /pq-server /app/pq-server
COPY --from=build /web /app/web
ENV DATA_DIR=/app/data WEB_DIR=/app/web HTTPS_ADDR=:9443 HTTP_ADDR=:9080 HTTPS_PUBLIC_PORT=9443
EXPOSE 9443 9080
ENTRYPOINT ["/app/pq-server"]
