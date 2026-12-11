#!/usr/bin/env bash
# Pruebas de terceros de la fecha de cada índice publicado en main.
#   pendientes  -> lista en pendientes.txt los índices sin release publicada (no borrador) «sello-indice-NNNNNN»
#   sellar      -> sellos RFC 3161 (DigiCert y Sectigo) y OpenTimestamps en salida/<índice>/, con pruebas.txt
#   publicar    -> exige la atestación de Sigstore (bundle) y crea una release por índice con notas según las pruebas obtenidas
#   actualizar  -> completa las pruebas OpenTimestamps; sube el resultado como *.completo.ots sin tocar el original
set -euo pipefail
MODO="${1:-}"
CA="${CYL_CA:-/etc/ssl/certs/ca-certificates.crt}"
TSAS="digicert=http://timestamp.digicert.com sectigo=http://timestamp.sectigo.com"
NOMBRE_TSA_digicert="DigiCert"; NOMBRE_TSA_sectigo="Sectigo"

etiqueta() { echo "sello-$(basename "$1" .json)"; }

sellado_publicado() { # 0 publicada; 1 no existe o es borrador; sale con error ante cualquier otra falla
  local d err
  if d="$(gh release view "$(etiqueta "$1")" --json isDraft --jq .isDraft 2>/tmp/gh-err)"; then
    [ "$d" = "false" ]; return
  fi
  err="$(cat /tmp/gh-err)"
  case "$err" in *"not found"*|*"Not Found"*) return 1 ;; esac
  echo "PROBLEMA: no se pudo consultar la release de $1: $err"; exit 1
}

verificar_tsr() { # $1 archivo de datos, $2 respuesta .tsr
  local tok cad r=1
  tok="$(mktemp)"; cad="$(mktemp)"
  if openssl ts -reply -in "$2" -token_out -out "$tok" 2>/dev/null \
     && openssl pkcs7 -inform DER -in "$tok" -print_certs -out "$cad" 2>/dev/null \
     && openssl ts -verify -data "$1" -in "$2" -CAfile "$CA" -untrusted "$cad" >/dev/null 2>&1; then r=0; fi
  rm -f "$tok" "$cad"; return $r
}

case "$MODO" in
pendientes)
  : > pendientes.txt
  shopt -s nullglob
  for f in indices/indice-[0-9][0-9][0-9][0-9][0-9][0-9].json; do
    sellado_publicado "$f" || echo "$f" >> pendientes.txt
  done
  echo "Índices por sellar: $(grep -c . pendientes.txt || true)"; cat pendientes.txt
  ;;
sellar)
  rm -rf salida && mkdir -p salida
  while IFS= read -r f; do
    [ -n "$f" ] || continue
    b="$(basename "$f" .json)"; d="salida/$b"; mkdir -p "$d"
    cp "$f" "$d/$b.json"
    (cd "$d" && sha256sum "$b.json" > "$b.sha256")
    : > "$d/pruebas.txt"
    openssl ts -query -data "$d/$b.json" -sha256 -cert -out "$d/$b.tsq"
    for par in $TSAS; do
      t="${par%%=*}"; url="${par#*=}"; nom="NOMBRE_TSA_$t"
      if curl -sS --fail --max-time 30 -H 'Content-Type: application/timestamp-query' --data-binary @"$d/$b.tsq" "$url" -o "$d/$b.$t.tsr" && verificar_tsr "$d/$b.json" "$d/$b.$t.tsr"; then
        hora="$(openssl ts -reply -in "$d/$b.$t.tsr" -text 2>/dev/null | sed -n 's/^Time stamp: //p')"
        echo "RFC 3161 ${!nom}: verificado ($hora)"
        echo "rfc3161 ${!nom} $hora" >> "$d/pruebas.txt"
      else
        echo "RFC 3161 ${!nom}: sin respuesta válida; se descarta"; rm -f "$d/$b.$t.tsr"
      fi
    done
    rm -f "$d/$b.tsq"
    if ! grep -q '^rfc3161 ' "$d/pruebas.txt"; then
      echo "PROBLEMA: ninguna autoridad de sellado de tiempo entregó un sello válido para $f; se omite y se reintenta en la próxima ejecución"
      rm -rf "$d"; continue
    fi
    if (cd "$d" && ots stamp "$b.json") && [ -s "$d/$b.json.ots" ]; then
      echo "ots pendiente" >> "$d/pruebas.txt"; echo "OpenTimestamps: prueba pendiente creada"
    else
      rm -f "$d/$b.json.ots"; echo "AVISO: OpenTimestamps no respondió para $f; la release se publica sin esa prueba"
    fi
    cp sellado/LEEME-sello.txt "$d/LEEME.txt"
  done < pendientes.txt
  ls -R salida
  ;;
publicar)
  BUNDLE="${2:-}"
  [ -n "$BUNDLE" ] && [ -s "$BUNDLE" ] || { echo "PROBLEMA: falta la atestación de Sigstore; no se publica nada"; exit 1; }
  fallas=0
  while IFS= read -r f; do
    [ -n "$f" ] || continue
    b="$(basename "$f" .json)"; d="salida/$b"; n="$((10#${b#indice-}))"
    if sellado_publicado "$f"; then echo "Ya publicado: $f"; continue; fi
    [ -d "$d" ] || { echo "PROBLEMA: $f no se pudo sellar en esta ejecución"; fallas=1; continue; }
    cmp -s "$f" "$d/$b.json" || { echo "PROBLEMA: el índice sellado no coincide con $f"; exit 1; }
    grep -q '^rfc3161 ' "$d/pruebas.txt" 2>/dev/null || { echo "PROBLEMA: $f no tiene ningún sello RFC 3161 válido; no se publica"; exit 1; }
    cp "$BUNDLE" "$d/$b.sigstore.json"
    lista="- Atestación de GitHub/Sigstore registrada en Rekor, emitida por el flujo sellado.yml en main."
    while read -r tipo quien hora; do
      case "$tipo" in
        rfc3161) lista="$lista"$'\n'"- Sello de tiempo RFC 3161 de $quien: $hora." ;;
        ots) lista="$lista"$'\n'"- OpenTimestamps (anclaje en Bitcoin): prueba pendiente; se completa en horas y el flujo semanal sube la versión completa como $b.json.completo.ots." ;;
      esac
    done < "$d/pruebas.txt"
    rm -f "$d/pruebas.txt"
    printf 'Pruebas de terceros de que el índice N° %s existía a más tardar en la fecha de cada sello (la fecha del sellado, no la de emisión del índice):\n\n%s\n\nCómo verificarlas: LEEME.txt.\n' "$n" "$lista" > notas.md
    gh release create "$(etiqueta "$f")" "$d"/* --target "$GITHUB_SHA" --title "Sello de terceros · índice N° $n" --notes-file notas.md
  done < pendientes.txt
  exit "$fallas"
  ;;
actualizar)
  for tag in $(gh release list --limit 1000 --json tagName,isDraft --jq '.[] | select(.isDraft == false) | .tagName | select(startswith("sello-indice-"))'); do
    b="${tag#sello-}"
    if gh release view "$tag" --json assets --jq '.assets[].name' | grep -qx "$b.json.completo.ots"; then continue; fi
    rm -rf ots && mkdir ots
    gh release download "$tag" --pattern "$b.json.ots" --dir ots 2>/dev/null || continue
    cp "ots/$b.json.ots" "ots/$b.json.completo.ots"
    antes="$(sha256sum < "ots/$b.json.completo.ots")"
    ots upgrade "ots/$b.json.completo.ots" || true
    if [ "$(sha256sum < "ots/$b.json.completo.ots")" != "$antes" ] && ots info "ots/$b.json.completo.ots" >/dev/null 2>&1; then
      gh release upload "$tag" "ots/$b.json.completo.ots" && echo "$tag: prueba OpenTimestamps completa subida"
    fi
  done
  ;;
*) echo "uso: $0 pendientes|sellar|publicar <bundle>|actualizar"; exit 2 ;;
esac
