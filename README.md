# Registro público de CertifyLatam

Este repositorio publica, separada del sitio web, la información que permite comprobar las certificaciones emitidas por CertifyLatam.

## Qué contiene

| Archivo o carpeta | Qué es |
|---|---|
| `claves-publicas.json` | Claves públicas con las que CertifyLatam firma sus registros (Ed25519 y ML-DSA-65, estándar FIPS 204 del NIST). |
| `confianza.json` | Huellas (SHA-256) de las claves vigentes, huella del índice inicial («génesis») de la cadena y nombre DNS (`_cyl-clave.certifylatam.com`) donde también se publican las huellas, como registro TXT «v=cyl1 huella=…». |
| `indices/` | Cada índice firmado, numerado de forma correlativa (`indice-000001.json`, `indice-000002.json`…). Un índice indica la versión vigente de cada certificación y vale como máximo 7 días. |
| `monitor/` | Programa que revisa todos los días que la cadena de índices no tenga saltos ni bifurcaciones, que el último no esté vencido y que el sitio certifylatam.com entregue exactamente el mismo índice. |
| `docs/` | Página verificadora espejo, publicada con GitHub Pages. Usa el índice de este repositorio, no el del sitio. |
| `sellado/` | Programa que, cada vez que se publica un índice, obtiene pruebas de terceros de su fecha y las publica como *release* `sello-indice-NNNNNN`. |

## Cómo verificar una certificación

1. Entra a la página verificadora del sitio (`https://certifylatam.com/?cyl_verificar=1`) o a la espejo de este repositorio, y escribe el código del sello.
2. La comprobación de las firmas se hace en tu navegador. El estado se muestra según el índice vigente, que vale como máximo 7 días: un cambio posterior a su emisión puede tardar hasta su vencimiento en verse.

## Pruebas de terceros de la fecha de cada índice

Cada índice publicado en `main` recibe, de forma automática, pruebas de terceros de que existía **a más tardar en la fecha del sello** (la fecha del sellado, no la de emisión del índice):

- **Sellos de tiempo RFC 3161** de hasta dos autoridades distintas (DigiCert y Sectigo); cada release indica cuáles se obtuvieron.
- **OpenTimestamps:** anclaje de la huella del índice en la cadena de bloques de Bitcoin; la prueba se completa en horas y el flujo semanal sube la versión completa.
- **Sigstore:** una atestación emitida por el flujo `sellado.yml` de este repositorio, en `main`, y registrada en Rekor, el registro público de transparencia de Sigstore. Prueba que el flujo vio el archivo en esa fecha; depende de GitHub y de Sigstore.

Las pruebas obtenidas, sus fechas y cómo verificarlas están en la *release* `sello-indice-NNNNNN` de cada índice. Para la atestación: `gh attestation verify indices/indice-NNNNNN.json --repo CertifyLatam/registro-publico --source-ref refs/heads/main --signer-workflow CertifyLatam/registro-publico/.github/workflows/sellado.yml`.

## Qué prueba y qué no prueba

- El sello criptográfico prueba que CertifyLatam emitió esa información y que no fue alterada.
- No es una firma electrónica avanzada en los términos de la Ley N° 19.799.
- No prueba que la empresa cumpla: indica el estado de su certificación según los criterios públicos de CertifyLatam.

## Contacto

Para reportar un sello falso o un uso indebido: verificacion@certifylatam.com
