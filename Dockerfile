# syntax=docker/dockerfile:1
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .

# Terminal do navegador (xterm.js) e QR: versões fixas e hash conferido, embutidos no binário do painel.
ADD --checksum=sha256:1f991ac3b4b283ebf96e60ae23a00a52765dd3a2e46fa6fdda9f1aab032f7495 https://cdn.jsdelivr.net/npm/@xterm/xterm@5.5.0/lib/xterm.js   internal/web/static/vendor/xterm.js
ADD --checksum=sha256:ba8e6985669488981ccf40c0cefe3aba80722cb6c92de7ad628b0bd717faf2b6 https://cdn.jsdelivr.net/npm/@xterm/xterm@5.5.0/css/xterm.css  internal/web/static/vendor/xterm.css
ADD --checksum=sha256:bdaefa370b1bfc42ee88d46fe6072400902a4d4b2d45cd93438dda9b23c97089 https://cdn.jsdelivr.net/npm/@xterm/addon-fit@0.10.0/lib/addon-fit.js internal/web/static/vendor/addon-fit.js
ADD --checksum=sha256:18ae399f81182bc9de916e9c77b195df20cc58d6f2d55a62b085a299f1bf1780 https://cdn.jsdelivr.net/npm/qrcode-generator@1.4.4/qrcode.js internal/web/static/vendor/qrcode.js

RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/sentinela ./cmd/server \
 && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/agents/sentinela-agent-linux-amd64 ./cmd/agent \
 && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o /out/agents/sentinela-agent-linux-arm64 ./cmd/agent

FROM alpine:3
RUN apk add --no-cache ca-certificates tzdata \
 && adduser -D -u 10001 sentinela \
 && mkdir /data && chown sentinela /data
COPY --from=build /out/ /app/
USER sentinela
ENV SENTINELA_ADDR=:8080 SENTINELA_DATA=/data SENTINELA_AGENT_DIR=/app/agents
VOLUME /data
EXPOSE 8080
ENTRYPOINT ["/app/sentinela"]
