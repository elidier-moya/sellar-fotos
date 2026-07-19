# sellar_fotos

Script en Python para sellar fotos (o cualquier archivo) con dos pruebas de existencia independientes, sin subir nunca el archivo original a ningún lado.

## ¿Qué hace?

Por cada foto o video, genera:

1. **RFC 3161** — timestamp firmado por una Autoridad de Timestamp (TSA), usando por defecto [FreeTSA](https://freetsa.org) (gratis, sin registro). Es la prueba con más reconocimiento formal en contextos legales.
2. **OpenTimestamps** — ancla el hash del archivo en la blockchain de Bitcoin. Gratis, descentralizado, y no depende de que ninguna empresa siga existiendo.

En ambos casos solo se envía el **hash SHA-256** del archivo — el contenido nunca sale de tu computadora.

Cada archivo sellado queda acompañado de:

| Archivo | Contenido |
|---|---|
| `foto.jpg.sha256` | hash SHA-256 en texto plano |
| `foto.jpg.tsr` | token de timestamp RFC 3161 (formato estándar) |
| `foto.jpg.ots` | prueba OpenTimestamps (formato estándar) |
| `foto.jpg.prueba.json` | resumen legible con fecha, hash y estado de cada sello |

## Instalación

Requiere Python 3.9+.

```bash
pip3 install rfc3161ng opentimestamps-client requests cryptography pyasn1
```

Si el comando `ots` no queda accesible en tu `PATH` después de instalar `opentimestamps-client`, el script te va a indicar cómo agregarlo.

## Uso

```bash
# Sellar todos los archivos soportados de una carpeta
python3 sellar_fotos.py stamp /ruta/a/fotos

# Sellar un solo archivo
python3 sellar_fotos.py stamp /ruta/a/foto.jpg

# Verificar todo el directorio
python3 sellar_fotos.py verify /ruta/a/fotos

# Verificar un solo archivo
python3 sellar_fotos.py verify /ruta/a/foto.jpg
```

La confirmación en Bitcoin de OpenTimestamps tarda entre 1 y 2 horas. Podés correr `verify` más tarde para completarla y ver la fecha exacta del bloque.

### Formatos soportados

`.jpg`, `.jpeg`, `.png`, `.heic`, `.heif`, `.tif`, `.tiff`, `.dng`, `.arw`, `.mov`, `.mp4`

## ¿Por qué dos métodos?

- **RFC 3161** depende de que FreeTSA (o la TSA que uses) siga operando, pero es el estándar reconocido en trámites legales y notariales.
- **OpenTimestamps** no depende de ningún tercero a largo plazo — una vez anclado en Bitcoin, la prueba es verificable para siempre — pero es un estándar más nuevo y menos conocido fuera de círculos técnicos.

Usar ambos da una prueba de existencia redundante: si uno falla o deja de estar disponible, el otro sigue siendo válido.

## Privacidad

Ni RFC 3161 ni OpenTimestamps suben el archivo original. Solo se transmite el hash SHA-256 del archivo (32 bytes) y, en el caso de OpenTimestamps, se consulta un explorador público de Bitcoin ([mempool.space](https://mempool.space)) para traducir un número de bloque a su fecha real — a ese explorador tampoco se le envía el hash de la foto, solo el número de bloque.

## Licencia

[BSD 3-Clause](LICENSE)
