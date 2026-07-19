#!/usr/bin/env python3
"""
sellar_fotos.py

Sella fotos (o cualquier archivo) con dos pruebas de existencia independientes:

  1. RFC 3161 — timestamp firmado por una Autoridad de Timestamp (TSA), por
     defecto FreeTSA (gratis, sin registro). Prueba formal / con más
     reconocimiento en contextos legales.
  2. OpenTimestamps — ancla el hash en la blockchain de Bitcoin. Gratis,
     descentralizado, no depende de que ninguna empresa siga existiendo.

Ninguno de los dos métodos sube el archivo original a ningún lado: solo se
envía el hash SHA-256. El contenido de la foto nunca sale de tu computadora.

Uso:
    python3 sellar_fotos.py stamp  /ruta/a/fotos          # sella todo el directorio
    python3 sellar_fotos.py stamp  /ruta/a/foto.jpg        # sella un solo archivo
    python3 sellar_fotos.py verify /ruta/a/fotos           # verifica todo el directorio
    python3 sellar_fotos.py verify /ruta/a/foto.jpg        # verifica un solo archivo

Instalación de dependencias (una sola vez):
    pip3 install rfc3161ng opentimestamps-client requests

Cada foto queda acompañada de:
    foto.jpg.sha256   -> hash SHA-256 en texto plano
    foto.jpg.tsr       -> token de timestamp RFC 3161 (binario, formato estándar)
    foto.jpg.ots       -> prueba OpenTimestamps (binario, formato estándar)
    foto.jpg.prueba.json -> resumen legible con fecha, hash y estado de cada sello
"""

import argparse
import hashlib
import json
import re
import shutil
import site
import subprocess
import sys
import traceback
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

try:
    import requests
except ImportError:
    print("Falta 'requests'. Instalá con: pip3 install requests")
    sys.exit(1)

try:
    import rfc3161ng
    from pyasn1.codec.der import decoder, encoder
    from pyasn1.type import univ
    from pyasn1.error import PyAsn1Error
    from cryptography import x509
    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives.asymmetric import padding, rsa, ec
    from cryptography.hazmat.primitives import hashes
except ImportError:
    print("Falta 'rfc3161ng'. Instalá con: pip3 install rfc3161ng")
    sys.exit(1)

# --- Configuración -----------------------------------------------------

EXTENSIONES_FOTO = {
    ".jpg", ".jpeg", ".png", ".heic", ".heif", ".tif", ".tiff",
    ".dng", ".arw", ".mov", ".mp4",
}

FREETSA_URL = "https://freetsa.org/tsr"
FREETSA_SIGNING_CERT_URL = "https://freetsa.org/files/tsa.crt"
CACHE_DIR = Path.home() / ".sellar_fotos_cache"
FREETSA_SIGNING_CERT_PATH = CACHE_DIR / "freetsa_tsa.crt"

# Explorador público de Bitcoin, usado solo para traducir un número de
# bloque a su fecha/hora exacta. Solo le mandamos el número de bloque, no
# el hash de la foto ni ningún otro dato tuyo.
MEMPOOL_API = "https://mempool.space/api"


# --- Utilidades ----------------------------------------------------------

def calcular_sha256(ruta: Path) -> bytes:
    """Devuelve el hash SHA-256 (bytes crudos) del contenido del archivo."""
    h = hashlib.sha256()
    with open(ruta, "rb") as f:
        for bloque in iter(lambda: f.read(1024 * 1024), b""):
            h.update(bloque)
    return h.digest()


def asegurar_certificado_freetsa() -> bytes:
    """Descarga (una vez) y cachea el certificado de firma de FreeTSA (no el
    de la CA raíz): es el que realmente firma cada respuesta. Lo pedimos
    aparte -en vez de extraerlo del propio token- porque extraerlo del
    token dispara un bug de decodificación ASN.1 en pyasn1/rfc3161ng."""
    CACHE_DIR.mkdir(exist_ok=True)
    if not FREETSA_SIGNING_CERT_PATH.exists():
        resp = requests.get(FREETSA_SIGNING_CERT_URL, timeout=20)
        resp.raise_for_status()
        FREETSA_SIGNING_CERT_PATH.write_bytes(resp.content)
    return FREETSA_SIGNING_CERT_PATH.read_bytes()


def encontrar_comando_ots() -> Optional[str]:
    """Busca el ejecutable 'ots' en el PATH y, si no está, en las rutas
    típicas donde pip lo deja al instalar en el directorio de usuario en
    macOS (esto pasa cuando esas carpetas no están en el PATH del shell)."""
    encontrado = shutil.which("ots")
    if encontrado:
        return encontrado

    candidatos = [
        Path(site.USER_BASE) / "bin" / "ots",
        Path.home() / "Library" / "Python" / "3.9" / "bin" / "ots",
        Path.home() / "Library" / "Python" / "3.10" / "bin" / "ots",
        Path.home() / "Library" / "Python" / "3.11" / "bin" / "ots",
        Path.home() / "Library" / "Python" / "3.12" / "bin" / "ots",
        Path.home() / "Library" / "Python" / "3.13" / "bin" / "ots",
        Path("/opt/homebrew/bin/ots"),
        Path("/usr/local/bin/ots"),
    ]
    for c in candidatos:
        if c.exists():
            return str(c)
    return None


OTS_CMD = encontrar_comando_ots()


def listar_archivos(ruta: Path):
    """Si es un archivo, lo devuelve solo. Si es directorio, devuelve todas
    las fotos/videos soportados dentro (no recursivo por defecto)."""
    if ruta.is_file():
        return [ruta]
    return sorted(
        p for p in ruta.iterdir()
        if p.is_file() and p.suffix.lower() in EXTENSIONES_FOTO
    )


# --- RFC 3161 --------------------------------------------------------------

# OID del atributo "messageDigest" en CMS/PKCS#7 (usado al validar la firma)
_ID_ATTR_MESSAGE_DIGEST = univ.ObjectIdentifier((1, 2, 840, 113549, 1, 9, 4))


def _cargar_certificado_firmante(signed_data, certificado_bytes=None):
    """Obtiene el certificado x509 que firmó la respuesta: el que viene
    incrustado en la propia respuesta TSA, o el que le pasemos nosotros."""
    if certificado_bytes:
        if b"-----BEGIN CERTIFICATE-----" in certificado_bytes:
            return x509.load_pem_x509_certificate(certificado_bytes, default_backend())
        return x509.load_der_x509_certificate(certificado_bytes, default_backend())
    certificado = signed_data["certificates"][0][0]
    return x509.load_der_x509_certificate(encoder.encode(certificado), default_backend())


def verificar_timestamp_robusto(tst_bytes, digest, hashname="sha256",
                                 certificado_bytes=None, nonce=None):
    """Equivalente a rfc3161ng.check_timestamp, pero soporta certificados
    de firma tanto RSA como EC (rfc3161ng 2.1.3 solo soporta RSA y falla
    con un TypeError cuando la TSA usa un certificado EC, como pasó al
    renovar FreeTSA su certificado)."""
    tst = tst_bytes
    if not isinstance(tst, rfc3161ng.TimeStampToken):
        tst, resto = decoder.decode(tst, asn1Spec=rfc3161ng.TimeStampToken())
        if resto:
            raise ValueError("datos sobrantes después del token")

    signed_data = tst.content
    certificado = _cargar_certificado_firmante(signed_data, certificado_bytes)

    if nonce is not None and int(tst.tst_info["nonce"]) != int(nonce):
        raise ValueError("nonce distinto o ausente")

    message_imprint = tst.tst_info.message_imprint
    hash_oid_esperado = rfc3161ng.__dict__["id_" + hashname]
    if (message_imprint.hash_algorithm[0] != hash_oid_esperado
            or bytes(message_imprint.hashed_message) != digest):
        raise ValueError("el hash del timestamp no coincide con el del archivo")

    if not len(signed_data["signerInfos"]):
        raise ValueError("la respuesta no tiene firma")

    signer_info = signed_data["signerInfos"][0]
    if tst.content["contentInfo"]["contentType"] != rfc3161ng.id_ct_TSTInfo:
        raise ValueError("tipo de contenido firmado incorrecto")

    contenido = bytes(decoder.decode(
        bytes(tst.content["contentInfo"]["content"]), asn1Spec=univ.OctetString()
    )[0])

    if len(signer_info["authenticatedAttributes"]):
        attrs = signer_info["authenticatedAttributes"]
        algo_oid = signer_info["digestAlgorithm"]["algorithm"]
        nombre_hash = rfc3161ng.oid_to_hash.get(algo_oid)
        if nombre_hash is None:
            raise ValueError("algoritmo de hash del firmante no soportado")
        clase_hash = getattr(hashlib, nombre_hash)
        digest_contenido = clase_hash(contenido).digest()
        encontrado = False
        for attr in attrs:
            if attr[0] == _ID_ATTR_MESSAGE_DIGEST:
                digest_firmado = bytes(decoder.decode(
                    bytes(attr[1][0]), asn1Spec=univ.OctetString()
                )[0])
                if digest_firmado != digest_contenido:
                    raise ValueError("el hash firmado no coincide con el contenido")
                s = univ.SetOf()
                for i, x in enumerate(attrs):
                    s.setComponentByPosition(i, x)
                datos_firmados = encoder.encode(s)
                encontrado = True
                break
        if not encontrado:
            raise ValueError("no se encontró el hash firmado")
    else:
        nombre_hash = hashname
        datos_firmados = contenido

    firma = bytes(signer_info["encryptedDigest"])
    clave_publica = certificado.public_key()
    algoritmo_hash = getattr(hashes, nombre_hash.upper())()

    if isinstance(clave_publica, rsa.RSAPublicKey):
        clave_publica.verify(firma, datos_firmados, padding.PKCS1v15(), algoritmo_hash)
    elif isinstance(clave_publica, ec.EllipticCurvePublicKey):
        clave_publica.verify(firma, datos_firmados, ec.ECDSA(algoritmo_hash))
    else:
        raise TypeError(f"tipo de clave pública no soportado: {type(clave_publica)}")

    return True


def sellar_rfc3161(ruta: Path, hash_bytes: bytes) -> dict:
    """Pide un timestamp RFC 3161 a FreeTSA y lo guarda como ruta.tsr.
    No usamos la verificación automática de rfc3161ng al pedirlo (tiene un
    bug con certificados EC); pedimos el token crudo y lo verificamos con
    nuestra propia función, que sí soporta EC."""
    timestamper = rfc3161ng.RemoteTimestamper(
        FREETSA_URL, certificate=None, hashname="sha256"
    )
    tst = timestamper.timestamp(digest=hash_bytes)  # no verifica internamente

    tsr_path = ruta.with_suffix(ruta.suffix + ".tsr")
    tsr_path.write_bytes(tst)

    info = rfc3161ng.get_timestamp(tst)

    # Verificamos ya mismo, contra el certificado de firma real de FreeTSA
    # (descargado aparte; extraerlo del propio token dispara un bug ASN.1)
    try:
        certificado = asegurar_certificado_freetsa()
        verificar_timestamp_robusto(
            tst, hash_bytes, hashname="sha256", certificado_bytes=certificado
        )
        verificado = True
    except Exception:  # noqa: BLE001
        verificado = False

    return {
        "ok": True,
        "verificado_al_sellar": verificado,
        "archivo_tsr": tsr_path.name,
        "fecha_certificada_utc": info.astimezone(timezone.utc).isoformat()
        if info else None,
        "tsa": "freetsa.org",
    }


def verificar_rfc3161(ruta: Path, hash_bytes: bytes) -> dict:
    tsr_path = ruta.with_suffix(ruta.suffix + ".tsr")
    if not tsr_path.exists():
        return {"ok": False, "motivo": "no existe archivo .tsr"}

    tst = tsr_path.read_bytes()
    try:
        certificado = asegurar_certificado_freetsa()
        valido = verificar_timestamp_robusto(
            tst, hash_bytes, hashname="sha256", certificado_bytes=certificado
        )
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "motivo": f"{type(e).__name__}: {e}"}

    return {"ok": bool(valido)}


# --- OpenTimestamps ----------------------------------------------------

def sellar_opentimestamps(ruta: Path) -> dict:
    """Llama al comando `ots` (opentimestamps-client) para sellar el archivo.
    Genera ruta.ots automáticamente."""
    if not OTS_CMD:
        return {
            "ok": False,
            "motivo": (
                "no se encontró el comando 'ots'. Instalalo con "
                "'pip3 install opentimestamps-client' y si sigue sin "
                "encontrarse, agregá su carpeta al PATH (ver mensaje "
                "impreso al iniciar el script)."
            ),
        }

    ots_path = ruta.with_suffix(ruta.suffix + ".ots")
    if ots_path.exists():
        ots_path.unlink()  # ots no sobreescribe, hay que limpiar antes

    resultado = subprocess.run(
        [OTS_CMD, "stamp", str(ruta)],
        capture_output=True, text=True,
    )
    if resultado.returncode != 0:
        return {"ok": False, "motivo": resultado.stderr.strip()}

    return {
        "ok": ots_path.exists(),
        "archivo_ots": ots_path.name,
        "nota": "La prueba en Bitcoin tarda ~1-2 horas en confirmarse. "
                "Corré 'verify' más tarde para completarla y ver la fecha "
                "exacta del bloque.",
    }


def obtener_fecha_bloque_btc(altura: int) -> Optional[str]:
    """Traduce un número de bloque de Bitcoin a su fecha/hora real,
    consultando el explorador público mempool.space. Solo se envía el
    número de bloque, ningún dato de la foto."""
    try:
        r1 = requests.get(f"{MEMPOOL_API}/block-height/{altura}", timeout=15)
        r1.raise_for_status()
        block_hash = r1.text.strip()

        r2 = requests.get(f"{MEMPOOL_API}/block/{block_hash}", timeout=15)
        r2.raise_for_status()
        ts_unix = r2.json()["timestamp"]

        fecha_utc = datetime.fromtimestamp(ts_unix, tz=timezone.utc)
        return fecha_utc.isoformat()
    except Exception:  # noqa: BLE001
        return None


def verificar_opentimestamps(ruta: Path) -> dict:
    """Verifica la prueba OpenTimestamps. No depende de tener un nodo
    Bitcoin propio (casi nadie lo tiene): primero intenta completar la
    prueba con 'ots upgrade' (trae el bloque de Bitcoin correspondiente si
    ya pasó suficiente tiempo), y después lee esa prueba con 'ots info'
    para saber si ya quedó anclada a un bloque específico. La fecha real
    de ese bloque se consulta aparte en un explorador público."""
    ots_path = ruta.with_suffix(ruta.suffix + ".ots")
    if not ots_path.exists():
        return {"ok": False, "motivo": "no existe archivo .ots"}
    if not OTS_CMD:
        return {"ok": False, "motivo": "no se encontró el comando 'ots'"}

    # Intenta completar la prueba (no falla si todavía no está lista o si
    # ya estaba completa; solo actualiza el archivo .ots si puede).
    subprocess.run([OTS_CMD, "upgrade", str(ots_path)], capture_output=True, text=True)

    info = subprocess.run(
        [OTS_CMD, "info", str(ots_path)], capture_output=True, text=True,
    )
    salida = info.stdout + info.stderr

    match = re.search(r"BitcoinBlockHeaderAttestation\((\d+)\)", salida)
    if match:
        altura = int(match.group(1))
        fecha = obtener_fecha_bloque_btc(altura)
        return {
            "ok": True,
            "confirmado_en_bitcoin": True,
            "bloque_btc": altura,
            "fecha_btc_utc": fecha,
        }

    if "PendingAttestation" in salida:
        return {
            "ok": True,
            "confirmado_en_bitcoin": False,
            "motivo": "la prueba ya está enviada a los calendarios de "
                      "OpenTimestamps, pero todavía no se ancló a un "
                      "bloque de Bitcoin (normal en las primeras horas; "
                      "volvé a correr 'verify' más tarde)",
        }

    return {"ok": False, "motivo": "no se encontraron atestaciones en el .ots"}


# --- Flujo principal -----------------------------------------------------

def sellar_archivo(ruta: Path):
    print(f"\n {ruta.name}")
    hash_bytes = calcular_sha256(ruta)
    hash_hex = hash_bytes.hex()

    hash_path = ruta.with_suffix(ruta.suffix + ".sha256")
    hash_path.write_text(hash_hex + "\n")
    print(f"   hash sha256: {hash_hex}")

    print("   sellando con RFC 3161 (FreeTSA)...")
    try:
        r_rfc = sellar_rfc3161(ruta, hash_bytes)
        if r_rfc["ok"] and r_rfc.get("verificado_al_sellar"):
            print(f"    RFC 3161 OK y verificado -> {r_rfc.get('archivo_tsr')}")
        elif r_rfc["ok"]:
            print(f"     RFC 3161 guardado pero no se pudo autoverificar "
                  f"-> {r_rfc.get('archivo_tsr')} (probá 'verify' luego)")
        else:
            print(f"   RFC 3161 falló: {r_rfc}")
    except Exception as e:  # noqa: BLE001
        motivo = f"{type(e).__name__}: {e}" if str(e) else type(e).__name__
        r_rfc = {"ok": False, "motivo": motivo}
        print(f"   RFC 3161 falló: {motivo}")
        if "--debug" in sys.argv:
            traceback.print_exc()

    print("   sellando con OpenTimestamps (Bitcoin)...")
    r_ots = sellar_opentimestamps(ruta)
    print(f"   OpenTimestamps OK -> {r_ots.get('archivo_ots')}"
          if r_ots["ok"] else f"    OpenTimestamps falló: {r_ots}")

    resumen = {
        "archivo": ruta.name,
        "hash_sha256": hash_hex,
        "sellado_el_local": datetime.now().astimezone().isoformat(),
        "rfc3161": r_rfc,
        "opentimestamps": r_ots,
    }
    resumen_path = ruta.with_suffix(ruta.suffix + ".prueba.json")
    resumen_path.write_text(json.dumps(resumen, indent=2, ensure_ascii=False))
    print(f"    resumen -> {resumen_path.name}")


def verificar_archivo(ruta: Path):
    print(f"\n🔍 {ruta.name}")
    hash_bytes = calcular_sha256(ruta)
    hash_hex = hash_bytes.hex()

    hash_path = ruta.with_suffix(ruta.suffix + ".sha256")
    if hash_path.exists():
        hash_guardado = hash_path.read_text().strip()
        if hash_guardado == hash_hex:
            print("   el hash actual coincide con el hash guardado (archivo intacto)")
        else:
            print("     el hash actual NO coincide — el archivo cambió desde que se selló")
    else:
        print("     no hay .sha256 guardado para comparar")

    r_rfc = verificar_rfc3161(ruta, hash_bytes)
    print(f"   RFC 3161: {'válido' if r_rfc['ok'] else ' X ' + str(r_rfc)}")

    r_ots = verificar_opentimestamps(ruta)
    if r_ots["ok"] and r_ots.get("confirmado_en_bitcoin"):
        fecha = r_ots.get("fecha_btc_utc")
        print(f"   OpenTimestamps: confirmado en el bloque de Bitcoin "
              f"#{r_ots['bloque_btc']}")
        if fecha:
            print(f"       fecha real del bloque (UTC): {fecha}")
        else:
            print("      (no se pudo consultar la fecha del bloque ahora; "
                  "probá de nuevo más tarde o buscá el bloque manualmente "
                  f"en https://mempool.space/block/{r_ots['bloque_btc']})")
    elif r_ots["ok"]:
        print(f"   OpenTimestamps:  {r_ots.get('motivo')}")
    else:
        print(f"   OpenTimestamps: X {r_ots.get('motivo')}")


def main():
    parser = argparse.ArgumentParser(
        description="Sella o verifica fotos con RFC 3161 + OpenTimestamps."
    )
    parser.add_argument("accion", choices=["stamp", "verify"],
                         help="stamp = sellar, verify = verificar")
    parser.add_argument("ruta", type=Path,
                         help="archivo o carpeta con las fotos")
    parser.add_argument("--debug", action="store_true",
                         help="mostrar el traceback completo si algo falla")
    args = parser.parse_args()

    if not args.ruta.exists():
        print(f"No existe: {args.ruta}")
        sys.exit(1)

    archivos = listar_archivos(args.ruta)
    if not archivos:
        print("No se encontraron archivos de foto/video soportados.")
        sys.exit(0)

    if args.accion == "stamp" and not OTS_CMD:
        base_usuario = Path(site.USER_BASE) / "bin"
        print(
            f"  No se encontró el comando 'ots' en el PATH.\n"
            f"   Probablemente está instalado en: {base_usuario}\n"
            f"   Agregalo a tu PATH corriendo esto y reabriendo la terminal:\n"
            f'   echo \'export PATH="{base_usuario}:$PATH"\' >> ~/.zshrc\n'
            f"   (los sellos RFC 3161 van a seguir funcionando igual)\n"
        )

    print(f"{'Sellando' if args.accion == 'stamp' else 'Verificando'} "
          f"{len(archivos)} archivo(s)...")

    for archivo in archivos:
        if args.accion == "stamp":
            sellar_archivo(archivo)
        else:
            verificar_archivo(archivo)

    print("\nListo.")


if __name__ == "__main__":
    main()
