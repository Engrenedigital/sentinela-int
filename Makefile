# Desenvolvimento fora do Docker (precisa de Go 1.27+ e acesso à internet).
VENDOR = internal/web/static/vendor

deps:
	go mod download

vendor:
	curl -fsSL https://cdn.jsdelivr.net/npm/@xterm/xterm@5.5.0/lib/xterm.js -o $(VENDOR)/xterm.js
	curl -fsSL https://cdn.jsdelivr.net/npm/@xterm/xterm@5.5.0/css/xterm.css -o $(VENDOR)/xterm.css
	curl -fsSL https://cdn.jsdelivr.net/npm/@xterm/addon-fit@0.10.0/lib/addon-fit.js -o $(VENDOR)/addon-fit.js
	curl -fsSL https://cdn.jsdelivr.net/npm/qrcode-generator@1.4.4/qrcode.js -o $(VENDOR)/qrcode.js
	cd $(VENDOR) && printf '%s\n' \
	  '1f991ac3b4b283ebf96e60ae23a00a52765dd3a2e46fa6fdda9f1aab032f7495  xterm.js' \
	  'ba8e6985669488981ccf40c0cefe3aba80722cb6c92de7ad628b0bd717faf2b6  xterm.css' \
	  'bdaefa370b1bfc42ee88d46fe6072400902a4d4b2d45cd93438dda9b23c97089  addon-fit.js' \
	  '18ae399f81182bc9de916e9c77b195df20cc58d6f2d55a62b085a299f1bf1780  qrcode.js' | sha256sum -c --quiet || { rm -f xterm.js xterm.css addon-fit.js qrcode.js; echo 'hash diferente: arquivos apagados'; exit 1; }

build: deps vendor
	CGO_ENABLED=0 go build -o bin/sentinela ./cmd/server
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o bin/agents/sentinela-agent-linux-amd64 ./cmd/agent
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o bin/agents/sentinela-agent-linux-arm64 ./cmd/agent

# Desenvolvimento local. Usa SENTINELA_MASTER_KEY se definida; senão o master.key antigo da
# pasta de dados; senão gera uma vez .dev-master.key (fora da pasta de dados, ignorado pelo git).
run: build
	@if [ -z "$$SENTINELA_MASTER_KEY" ] && [ ! -f "$${SENTINELA_DATA:-./data}/master.key" ]; then \
	  [ -s .dev-master.key ] || (umask 077; openssl rand -base64 32 > .dev-master.key) || exit 1; \
	  export SENTINELA_MASTER_KEY="$$(cat .dev-master.key)"; \
	fi; \
	SENTINELA_AGENT_DIR=bin/agents SENTINELA_PUBLIC_URL=http://localhost:8080 bin/sentinela

test:
	go test ./...

.PHONY: deps vendor build run test
