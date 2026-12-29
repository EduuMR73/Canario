# SBOM

Este documento es la descripción del SBOM; el catálogo está en el artefacto `sbom` del run. Aquí, cómo obtenerlo y verificarlo.

## Qué describe

Un fichero CycloneDX JSON por cada pieza que se construye en el CI:

- Producción: `api.cdx.json`, `caddy.cdx.json`, `postgres.cdx.json` y `redis.cdx.json`.
  El de caddy describe nuestro binario, el que compila `proxy/Dockerfile` ([modelo de amenazas](threat-model.md), 6.17), y no el oficial: `github.com/caddyserver/caddy/v2` v2.11.9 con `golang.org/x/net` v0.64.0, `github.com/klauspost/compress` v1.20.2 y `stdlib` v1.27.5. La batería lo comprueba, con el de la imagen oficial como control (que no se publica).
- Desarrollo: `mailpit.cdx.json` (el correo de desarrollo; no va a producción). La batería comprueba que lleva `golang.org/x/net` v0.65.0 y `stdlib` v1.27.5.
- La SPA: `spa.cdx.json`, de `spa/package-lock.json` con las dependencias de desarrollo, que se ejecutan al compilar.

Los genera `tests/security/verificar_escaneos.py`, sección h), con Trivy 0.74.0 fijado por versión y digest (`IMG_TRIVY`), sin red. Cada SBOM de imagen lleva en `metadata.component` el `ImageID` de la imagen escaneada, que la batería comprueba igual al `Config` del `manifest.json` del tar exportado.

Antes de subirlo, `tests/security/ejecutar_ci.py` lo sanea por listas cerradas (claves, propiedades de Trivy y etiquetas de las imágenes, sin vulnerabilidades ni secretos) y lo publica todo o nada. Los detalles y el porqué están en el [modelo de amenazas](threat-model.md), 6.17, y en [pruebas.md](pruebas.md).

## Cómo obtenerlo

Solo lo sube `ci.yml`, en el job `escaneos`. `vigilancia.yml` lo genera y lo sanea, pero no lo sube. En PowerShell, en un directorio nuevo fuera del repositorio:

```powershell
gh run download <id del run> -n sbom
```

Salen los seis ficheros `.cdx.json`. Si falta alguno, el run no es válido: la publicación es todo o nada.

## Cómo verificarlo

El log del job `escaneos` y el resumen del paso llevan una línea por fichero publicado:

```
PASA  sbom: <nombre> (produccion|desarrollo|spa) <k> componentes, imagen <ImageID>, fichero sha256:<hex>
```

El sha256 de cada fichero descargado tiene que ser exactamente el `<hex>` de su línea:

```powershell
Get-FileHash -Algorithm SHA256 .\api.cdx.json
```

`Get-FileHash` lo da en mayúsculas; la línea, en minúsculas. Si no coincide, o si el log no se puede leer, el fichero no está verificado.

El log y el resumen pasan por el enmascarado del runner de GitHub y los artefactos no: un artefacto lleva exactamente lo que publicó `ejecutar_ci.py`, filtrado por sus detectores, y puede llevar texto que en el log sale como `***` (caso observado en el junit de `unitarios` del run 50305593292; causa no confirmada, ver el [modelo de amenazas](threat-model.md), 6.17). Si una línea `PASA  sbom:` saliera enmascarada, se coteja con la línea equivalente de `junit-escaneos`, que no pasa por el enmascarado (el resumen sí pasa); si no, queda como no verificada.

## Plazos

- El artefacto `sbom` se guarda 14 días; los `junit-<job>`, 7.
- En un repositorio público, GitHub desactiva los workflows programados tras 60 días sin actividad. Sin actividad no hay SBOM nuevo de main (ni la vigilancia diaria) y los artefactos que había caducan.

## Límites

- Describe lo que se construye en el CI, no lo desplegado, hasta que Q17 compare el `ImageID` con la imagen promovida.
- No va firmado: `attest-sbom` necesita `id-token: write`, que el CI no concede.
- Trivy no ve el OpenSSL ni la libpq que traen dentro los wheels de `cryptography` y `psycopg-binary`, ni el propio CPython: el SBOM tampoco los lista.
- El repositorio es público: cualquiera con cuenta en GitHub puede descargar el artefacto. Por eso sale saneado.
- La fecha de la base de datos de Trivy no viaja en el SBOM ni en el log del CI (solo queda en el PC); las versiones de Trivy, sí, en `metadata.tools`.
