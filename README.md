# Registro público de CertifyLatam

Este repositorio publica, separada del sitio web, la información que permite comprobar las certificaciones emitidas por CertifyLatam.

## Qué contiene

| Archivo o carpeta | Qué es |
|---|---|
| `claves-publicas.json` | Claves públicas con las que CertifyLatam firma sus registros (Ed25519 y ML-DSA-65, estándar FIPS 204 del NIST). |
| `confianza.json` | Huellas (SHA-256) de las claves vigentes y huella del índice inicial («génesis») de la cadena. |
| `indices/` | Cada índice firmado, numerado de forma correlativa (`indice-000001.json`, `indice-000002.json`…). Un índice indica la versión vigente de cada certificación y vale como máximo 7 días. |
| `monitor/` | Programa que revisa todos los días que la cadena de índices no tenga saltos ni bifurcaciones, que el último no esté vencido y que el sitio certifylatam.com entregue exactamente el mismo índice. |
| `docs/` | Página verificadora espejo, publicada con GitHub Pages. Usa el índice de este repositorio, no el del sitio. |
| `sellado/` | Programa que, cada vez que se publica un índice, obtiene pruebas de terceros de su fecha y las publica como *release* `sello-indice-NNNNNN`. |

## Cómo verificar una certificación

1. Entra a la página verificadora del sitio (`https://certifylatam.com/?cyl_verificar=1`) o a la espejo de este repositorio, y escribe el código del sello.
2. La comprobación de las firmas se hace en tu navegador. El estado se muestra según el índice vigente, que vale como máximo 7 días: un cambio posterior a su emisión puede tardar hasta su vencimiento en verse.

## Pruebas de terceros de la fecha de cada índice

Cada índice publicado recibe, de forma automática, tres pruebas independientes de que existía en una fecha determinada:

- **Sigstore:** una atestación firmada por el flujo de GitHub de este repositorio y registrada en Rekor, el registro público de transparencia de Sigstore (`gh attestation verify indices/indice-NNNNNN.json --repo CertifyLatam/registro-publico`).
- **RFC 3161:** sellos de tiempo de dos autoridades de sellado distintas (DigiCert y Sectigo).
- **OpenTimestamps:** anclaje del índice en la cadena de bloques de Bitcoin; la prueba se completa en horas y el flujo la actualiza cada semana.

Las pruebas y las instrucciones para verificarlas están en la *release* `sello-indice-NNNNNN` de cada índice.

## Qué prueba y qué no prueba

- El sello criptográfico prueba que CertifyLatam emitió esa información y que no fue alterada.
- No es una firma electrónica avanzada en los términos de la Ley N° 19.799.
- No prueba que la empresa cumpla: indica el estado de su certificación según los criterios públicos de CertifyLatam.

## Contacto

Para reportar un sello falso o un uso indebido: verificacion@certifylatam.com
