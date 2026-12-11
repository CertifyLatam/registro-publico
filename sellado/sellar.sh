#!/usr/bin/env bash
# Sella con terceros los índices aún no sellados:
#   - sellos de tiempo RFC 3161 de dos autoridades (DigiCert y Sectigo);
#   - OpenTimestamps (anclaje en Bitcoin; la prueba se completa en horas y se actualiza después);
#   - la atestación de Sigstore/Rekor la crea el paso anterior del workflow (actions/attest-build-provenance).
# Uso: sellado/sellar.sh pendientes   -> escribe la lista de índices sin sellar
#      sellado/sellar.sh sellar <bundle> -> genera las pruebas en salida/
#      sellado/sellar.sh publicar        -> crea una release por índice (solo en main)
#      sellado/sellar.sh actualizar      -> completa las pruebas OpenTimestamps pendientes
set -euo pipefail
MODO="${1:-}"
CA=/etc/ssl/certs/ca-certificates.crt
declare -A TSA=( [digicert]="http://timestamp.digicert.com" [sectigo]="http://timestamp.sectigo.com" )

etiqueta() { local b; b="$(basename "$1" .json)"; echo "sello-${b}"; }

case "$MODO" in
pendientes)
  : > pendientes.txt
  shopt -s nullglob
  for f in indices/indice-[0-9][0-9][0-9][0-9][0-9][0-9].json; do
    if [ "${PRUEBA:-}" = "1" ] || ! gh release view "$(etiqueta "$f")" >/dev/null 2>&1; then echo "$f" >> pendientes.txt; fi
  done
  # En modo prueba solo se sella el último índice.
  if [ "${PRUEBA:-}" = "1" ] && [ -s pendientes.txt ]; then tail -n 1 pendientes.txt > p && mv p pendientes.txt; fi
  echo "Índices por sellar: $(wc -l < pendientes.txt)"; cat pendientes.txt
  ;;
sellar)
  BUNDLE="${2:-}"
  rm -rf salida && mkdir -p salida
  while IFS= read -r f; do
    [ -n "$f" ] || continue
    b="$(basename "$f" .json)"; d="salida/$b"; mkdir -p "$d"
    cp "$f" "$d/$b.json"
    (cd "$d" && sha256sum "$b.json" > "$b.sha256")
    openssl ts -query -data "$d/$b.json" -sha256 -cert -out "$d/$b.tsq"
    ok=0
    for t in "${!TSA[@]}"; do
      if curl -sS --fail --max-time 30 -H 'Content-Type: application/timestamp-query' --data-binary @"$d/$b.tsq" "${TSA[$t]}" -o "$d/$b.$t.tsr"; then
        openssl ts -reply -in "$d/$b.$t.tsr" -token_out -out "$d/tok.der"
        openssl pkcs7 -inform DER -in "$d/tok.der" -print_certs -out "$d/cad.pem"
        if openssl ts -verify -data "$d/$b.json" -in "$d/$b.$t.tsr" -CAfile "$CA" -untrusted "$d/cad.pem" >/dev/null; then
          echo "RFC 3161 $t: verificado"; openssl ts -reply -in "$d/$b.$t.tsr" -text | grep -E 'Time stamp:|TSA:' || true; ok=$((ok+1))
        else echo "RFC 3161 $t: la respuesta NO verificó; se descarta"; rm -f "$d/$b.$t.tsr"; fi
        rm -f "$d/tok.der" "$d/cad.pem"
      else echo "RFC 3161 $t: sin respuesta"; fi
    done
    rm -f "$d/$b.tsq"
    [ "$ok" -ge 1 ] || { echo "PROBLEMA: ninguna autoridad de sellado de tiempo respondió para $f"; exit 1; }
    (cd "$d" && ots stamp "$b.json") && echo "OpenTimestamps: prueba pendiente creada"
    if [ -n "$BUNDLE" ] && [ -f "$BUNDLE" ]; then cp "$BUNDLE" "$d/$b.sigstore.json"; fi
    cp sellado/LEEME-sello.txt "$d/LEEME.txt"
  done < pendientes.txt
  ls -R salida
  ;;
publicar)
  while IFS= read -r f; do
    [ -n "$f" ] || continue
    b="$(basename "$f" .json)"; n="$((10#${b#indice-}))"
    gh release create "$(etiqueta "$f")" salida/"$b"/* --target "$GITHUB_SHA" \
      --title "Sello de terceros · índice N° $n" \
      --notes "Pruebas de terceros de que el índice N° $n existía en la fecha indicada: atestación de Sigstore (registro público Rekor), sellos de tiempo RFC 3161 de DigiCert y Sectigo, y OpenTimestamps (anclaje en Bitcoin). Ver LEEME.txt para verificarlas."
  done < pendientes.txt
  ;;
actualizar)
  for tag in $(gh release list --limit 1000 --json tagName --jq '.[].tagName | select(startswith("sello-indice-"))'); do
    rm -rf ots && mkdir ots
    gh release download "$tag" --pattern '*.ots' --dir ots || continue
    for o in ots/*.ots; do
      [ -f "$o" ] || continue
      antes="$(sha256sum "$o")"
      ots upgrade "$o" || true
      if [ "$(sha256sum "$o")" != "$antes" ]; then gh release upload "$tag" "$o" --clobber && echo "$tag: prueba OpenTimestamps actualizada"; fi
      rm -f "$o.bak"
    done
  done
  ;;
*) echo "uso: $0 pendientes|sellar|publicar|actualizar"; exit 2 ;;
esac
