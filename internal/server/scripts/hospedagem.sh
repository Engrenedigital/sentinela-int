#!/bin/bash
# Sites WordPress de uma hospedagem compartilhada (sem root). Enviado pelo painel para
# ~/.sentinela/hospedagem.sh. Modos: medir | um <pasta> | iniciar | atualizar | status
# Linhas para o painel começam com "@" e são separadas por TAB.
set -u; umask 077
export LC_ALL=C
S=$HOME/.sentinela; BK=$HOME/sentinela-backups; mkdir -p "$S" "$BK"
WPC=$(command -v wp || echo /usr/local/bin/wp)
TAB=$'\t'

php_de() { # versão (8.3) -> binário da linha de comando
  local v=${1//./} p
  for p in "/opt/alt/php$v/usr/bin/php" "/opt/cpanel/ea-php$v/root/usr/bin/php"; do [ -n "$v" ] && [ -x "$p" ] && { echo "$p"; return; }; done
  for v in 83 82 81 84 80 74; do for p in "/opt/alt/php$v/usr/bin/php" "/opt/cpanel/ea-php$v/root/usr/bin/php"; do [ -x "$p" ] && { echo "$p"; return; }; done; done
  command -v php
}
WP() { WP_CLI_PHP=$PHP timeout "${LIM:-120}" "$PHP" -d memory_limit=512M -d display_errors=0 "$WPC" --path="$D" "$@" </dev/null; }
WPS() { WP --skip-plugins --skip-themes "$@"; }
limpa() { tr -d '\r\t' | tr '\n' ' ' | cut -c1-200; }

# Descobre URL e a versão de PHP que o site usa na web: a lista de atualizações depende dela.
abre() {
  D=$1; PHP=$(php_de ""); PV=""
  URL=$(WPS option get home 2>/dev/null | grep -E '^https?://[A-Za-z0-9./:_-]+$' | tail -1)
  [ -n "$URL" ] || return 1
  PV=$(curl -ksIL -m 20 "$URL/" 2>/dev/null | tr -d '\r' | sed -nE 's/^x-powered-by: PHP\/([0-9]+\.[0-9]+).*/\1/Ip' | tail -1)
  PHP=$(php_de "$PV")
}

um() {
  local e="" core="" novo="" pl="" th="" tot http lista
  if ! [ -x "$(command -v "$WPC")" ]; then echo "@S$TAB$1$TAB$TAB$TAB$TAB$TAB$TAB$TAB${TAB}wp-cli não encontrado"; return; fi
  if ! abre "$1"; then echo "@S$TAB$1$TAB$TAB$TAB$TAB$TAB$TAB$TAB${TAB}$( (WPS option get home 2>&1 | tail -1 | limpa) ) (o WordPress não abriu)"; return; fi
  http=$(curl -ksL -o /dev/null -m 30 -w '%{http_code}' "$URL/" 2>/dev/null)
  core=$(WPS core version 2>/dev/null | grep -E '^[0-9][0-9A-Za-z.-]*$' | tail -1)
  local er=$S/e.$$; novo=$(WPS core check-update --field=version 2>"$er" | grep -E '^[0-9.]+$' | sort -V | tail -1)
  lista=$(WPS plugin list --fields=name,status,version,update,update_version --format=csv 2>>"$er" | grep -E '^[^,]+,(active|inactive|active-network|must-use|dropin),') 
  tot=$(printf '%s' "$lista" | grep -c .)
  pl=$(printf '%s\n' "$lista" | awk -F, '$4=="available"{printf "%s,%s,%s;",$1,$3,$5}')
  th=$(WPS theme list --fields=name,status,version,update,update_version --format=csv 2>>"$er" | awk -F, '$4=="available"{printf "%s,%s,%s;",$1,$3,$5}')
  # Lista vazia com plugins na pasta é falha de leitura, não "em dia".
  if [ "$tot" = 0 ] && [ -n "$(find "$D/wp-content/plugins" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | head -1)" ]; then e="não consegui ler os plugins"; fi
  grep -qiE 'could not establish|não foi possível estabelecer' "$er" && e="sem resposta do wordpress.org"
  [ -n "$core" ] || e="não consegui ler a versão do WordPress"
  rm -f "$er"
  printf '@S\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$D" "$URL" "$http" "$PV" "$core" "$novo" "$pl" "$th" "$e"
}

medir() {
  find "$HOME" -maxdepth 6 \( -name wp-content -o -name node_modules -o -name '.?*' -o -name sentinela-backups -o -name 'backup*' -o -name 'softaculous_backups' -o -name mail \) -prune -o -name wp-config.php -print 2>/dev/null |
    while IFS= read -r f; do d=${f%/wp-config.php}; [ -f "$d/wp-load.php" ] && (cd "$d" && pwd -P); done | sort -u | tr '\n' '\0' |
    xargs -0 -r -P 3 -I{} bash "$0" um {}
  echo "@FIM"
}

# ---- atualização ----

pagina() { # URL -> "código tamanho erros"
  local t=$S/pg.$$ c n; c=$(curl -ksL -m 60 -o "$t" -w '%{http_code}' -H 'Cache-Control: no-cache' "$1?sentinela=$RANDOM$RANDOM" 2>/dev/null)
  n=$(grep -ciE 'fatal error|erro crítico|critical error|error establishing a database|erro ao estabelecer' "$t" 2>/dev/null)
  echo "${c:-000} $(wc -c <"$t" 2>/dev/null || echo 0) ${n:-0}"; rm -f "$t"
}
retrato() { H0=($(pagina "$URL/")); L0=($(pagina "$URL/wp-login.php")); }
igual() { # o site continua como no retrato?
  local i a b
  # O PHP da web guarda o código antigo em cache por alguns segundos e a página ainda abriria
  # com o site já quebrado. A linha de comando lê os arquivos novos na hora.
  WP plugin list --format=count >/dev/null 2>&1 || { echo "o WordPress não abre mais pela linha de comando"; return 1; }
  sleep "${1:-8}"
  for i in 1 2 3; do
    a=($(pagina "$URL/")); b=($(pagina "$URL/wp-login.php"))
    echo "página inicial ${a[*]} (antes ${H0[*]}); login ${b[*]} (antes ${L0[*]})"
    [ "${a[0]}" = "${H0[0]}" ] && [ "${a[2]}" = 0 ] && [ $((a[1] * 3)) -ge "${H0[1]}" ] && [ "${b[0]}" = "${L0[0]}" ] && [ "${b[2]}" -le "${L0[2]}" ] && return 0
    sleep 10
  done; return 1
}
PASTAS="wp-admin wp-includes wp-content/plugins wp-content/themes wp-content/mu-plugins wp-content/languages"

copia() {
  local p l=() rc
  for p in $PASTAS; do
    if [ -L "$D/$p" ]; then echo "$p é um atalho para outra pasta"; return 1; fi
    if [ -d "$D/$p" ]; then l+=("$p"); fi
  done
  # Sem <(…): há hospedagem sem /dev/fd (CageFS), e a cópia sairia sem estes arquivos.
  (cd "$D" && find . -maxdepth 1 -type f \( -name '*.php' -o -name '.htaccess' -o -name '*.html' -o -name '*.txt' -o -name '.user.ini' \) -print0) >"$B/raiz.txt"
  grep -qz '^\./wp-config\.php$' "$B/raiz.txt" && grep -qz '^\./wp-load\.php$' "$B/raiz.txt" || { echo "não achei os arquivos principais do site"; return 1; }
  LIM=900 WPS db export "$B/banco.sql" >/dev/null 2>"$B/erro.txt" || { echo "o banco não foi copiado: $(tail -1 "$B/erro.txt")"; return 1; }
  tail -c 300 "$B/banco.sql" | grep -q 'Dump completed' || { echo "a cópia do banco ficou incompleta"; return 1; }
  timeout 1800 tar -C "$D" -czf "$B/codigo.tgz" "${l[@]}" --null -T "$B/raiz.txt" 2>"$B/erro.txt"; rc=$?
  [ $rc -le 1 ] && gzip -t "$B/codigo.tgz" || { echo "a cópia dos arquivos falhou: $(tail -1 "$B/erro.txt")"; return 1; }
  rm -f "$B/erro.txt" "$B/raiz.txt"
}

volta() { # 1º o código; o banco só se ainda for preciso (evita perder pedidos/cadastros feitos no meio)
  local t p n; t=$B/volta; mkdir "$t" && tar -xzf "$B/codigo.tgz" -C "$t" || return 1
  for p in $PASTAS; do
    [ -d "$t/$p" ] || continue
    n=$B/descartado-${p//\//-}
    if [ -e "$D/$p" ]; then mv "$D/$p" "$n" || return 1; fi
    mv "$t/$p" "$D/$p" || { mv "$n" "$D/$p"; return 1; }
  done
  find "$t" -maxdepth 1 -type f -exec cp -p {} "$D/" \; || return 1
  rm -f "$D/.maintenance"; rm -rf "$t"; WPS cache flush >/dev/null 2>&1
  if igual; then COMO="só o código"; return 0; fi
  echo "o código voltou mas o site não; restaurando o banco"
  LIM=900 WPS db import "$B/banco.sql" >/dev/null || return 1
  WPS cache flush >/dev/null 2>&1; COMO="código e banco"; igual
}

etapa() { printf '@E\t%s\t%s\n' "$D" "$1"; }
fim() { printf '@R\t%s\t%s\t%s\n' "$D" "$1" "$2"; }

site() { # 0 = pode seguir para o próximo
  local m ruim=""
  D=$1; etapa "conferindo"
  abre "$D" || { fim recusado "o WordPress não abriu"; return 0; }
  retrato
  case ${H0[0]} in 2*) ;; *) fim recusado "antes de mexer, o site já respondia ${H0[0]}"; return 0 ;; esac
  [ "${H0[2]}" = 0 ] || { fim recusado "o site já mostrava erro antes de mexer"; return 0; }
  WP plugin list --format=count >/dev/null 2>&1 || { fim recusado "algum plugin ou tema impede o wp-cli de abrir o site"; return 0; }
  local nome; nome=$(echo "${URL#*//}" | tr -c 'A-Za-z0-9.\n' '_')
  B=$BK/$nome-$(date +%Y%m%d-%H%M%S); mkdir "$B" || { fim recusado "não consegui criar a cópia"; return 0; }
  etapa "fazendo cópia de segurança"
  m=$(copia) || { rm -rf "$B"; fim recusado "$(echo "$m" | limpa)"; return 0; }
  etapa "atualizando plugins"; LIM=1200 WP plugin update --all 2>&1 | tee "$B/plugins.log"; igual || ruim="os plugins"
  if [ -z "$ruim" ]; then etapa "atualizando temas"; LIM=600 WP theme update --all 2>&1 | tee "$B/temas.log"; igual || ruim="os temas"; fi
  if [ -z "$ruim" ]; then
    etapa "atualizando o WordPress"; LIM=900 WP core update 2>&1; WP core update-db 2>&1
    LIM=1200 WP plugin update --all 2>&1 | tee "$B/plugins.log" # os que só aceitam o WordPress novo
    if WPS plugin is-active woocommerce 2>/dev/null; then WP wc update 2>&1; fi
    if WPS plugin is-active elementor 2>/dev/null; then WP elementor update db 2>&1; fi
    WP cache flush >/dev/null 2>&1; igual 60 || ruim="o WordPress"
  fi
  if [ -n "$ruim" ]; then
    etapa "voltando atrás"
    if volta; then um "$D"; fim voltou "quebrou ao atualizar $ruim; voltei à versão anterior ($COMO)"
    else fim erro "quebrou ao atualizar $ruim e a volta falhou; cópia em $B"; fi
    return 1
  fi
  # Guarda as 2 cópias mais novas deste site.
  ls -1d "$BK/$nome"-20[0-9][0-9][0-9][0-9][0-9][0-9]-[0-9][0-9][0-9][0-9][0-9][0-9] 2>/dev/null | sort -r | tail -n +3 | while IFS= read -r x; do rm -rf "$x"; done
  etapa "medindo de novo"; um "$D"
  local falta; falta=$(awk 'NF>=4 && $NF=="Error"{print $1}' "$B/plugins.log" "$B/temas.log" 2>/dev/null | sort -u | tr '\n' ' ')
  [ -n "$falta" ] && falta="; não atualizou: $falta(confira a licença ou o registro)"
  fim ok "atualizado$falta; cópia em $B"; return 0
}

atualizar() {
  echo $$ >"$S/pid"
  while IFS= read -r p <&3; do [ -n "$p" ] || continue
    site "$p" || { echo "parei aqui: os sites seguintes não foram tocados"; break; }
  done 3<"$S/lista"
  echo "@FIM"
}

case ${1:-} in
um) um "$2" ;;
medir) medir ;;
iniciar) # a trava passa para o processo de fundo, que segue mesmo se o painel desconectar
  exec 9>"$S/trava"; flock -n 9 || { echo "@OCUPADO"; exit 0; }
  mv "$S/lista.nova" "$S/lista"; : >"$S/log"
  nohup setsid bash "$0" atualizar >>"$S/log" 2>&1 </dev/null &
  echo "@INICIADO" ;;
atualizar) atualizar ;;
status) q=$(stat -c %Y "$S/log" 2>/dev/null || echo 0)
  if flock -n "$S/trava" true; then printf '@PARADO\t%s\n' "$q"; else printf '@RODANDO\t%s\n' "$q"; fi; tail -c 200000 "$S/log" 2>/dev/null ;;
esac
