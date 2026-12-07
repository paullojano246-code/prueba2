"""
Sistema de Encriptación Simétrica (AES-256-GCM y Fernet) con interfaz web en localhost
y compatibilidad para despliegue en la nube.

Utiliza únicamente la librería estándar de Python 3 y el paquete `cryptography`.
"""

import base64
import json
import os
import socket
import threading
import time
import webbrowser
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography.exceptions import InvalidTag
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

CARPETA_SALIDA = "archivos_guardados"
SESION_ACTUAL = []
BLOQUEO_SESION = threading.Lock()


# ==============================================================================
# FUNCIONES CRIPTOGRÁFICAS: AES-256-GCM
# ==============================================================================

def generar_clave_aes_gcm() -> str:
    """
    Genera una clave simétrica de 256 bits (32 bytes) para AES-256-GCM
    y la devuelve codificada en Base64 (UTF-8).
    """
    # Paso 1: Generar 256 bits aleatorios criptográficamente seguros.
    clave_bytes = AESGCM.generate_key(bit_length=256)
    # Paso 2: Codificar en Base64 estándar para transporte e intercambio.
    return base64.b64encode(clave_bytes).decode("utf-8")


def cifrar_aes_gcm(texto_plano: str, clave_b64: str) -> str:
    """
    Cifra un texto en UTF-8 usando AES-256-GCM con etiqueta GHASH de 128 bits
    y un nonce aleatorio de 96 bits (12 bytes) por operación.
    Retorna `nonce + criptograma` (que incluye el tag GHASH) en Base64.
    """
    # Paso 1: Decodificar la clave de 256 bits desde Base64.
    clave_bytes = base64.b64decode(clave_b64.encode("utf-8"), validate=True)
    if len(clave_bytes) != 32:
        raise ValueError("La clave AES-256-GCM debe tener exactamente 32 bytes (256 bits).")

    # Paso 2: Instanciar AESGCM (sin CBC ni padding, con etiqueta GHASH de 128 bits).
    aesgcm = AESGCM(clave_bytes)

    # Paso 3: Generar un nonce único de 96 bits (12 bytes) para esta operación.
    nonce = os.urandom(12)

    # Paso 4: Cifrar el texto plano; AESGCM adjunta automáticamente el tag GHASH de 16 bytes.
    criptograma = aesgcm.encrypt(nonce, texto_plano.encode("utf-8"), None)

    # Paso 5: Empaquetar nonce + criptograma y codificar en Base64.
    paquete = nonce + criptograma
    return base64.b64encode(paquete).decode("utf-8")


def descifrar_aes_gcm(paquete_b64: str, clave_b64: str) -> str:
    """
    Descifra un paquete Base64 (`nonce + criptograma`) usando AES-256-GCM.
    Verifica la autenticidad mediante la etiqueta GHASH de 128 bits.
    """
    # Paso 1: Decodificar clave y paquete desde Base64.
    clave_bytes = base64.b64decode(clave_b64.encode("utf-8"), validate=True)
    if len(clave_bytes) != 32:
        raise ValueError("La clave AES-256-GCM debe tener exactamente 32 bytes (256 bits).")

    paquete = base64.b64decode(paquete_b64.encode("utf-8"), validate=True)
    # 12 bytes de nonce + al menos 16 bytes de tag GHASH = 28 bytes mínimos.
    if len(paquete) < 28:
        raise ValueError("El criptograma AES-256-GCM es demasiado corto o está corrupto.")

    # Paso 2: Separar el nonce de 96 bits (12 bytes) del criptograma con tag GHASH.
    nonce = paquete[:12]
    criptograma = paquete[12:]

    # Paso 3: Descifrar y autenticar; lanza InvalidTag si la clave o datos no coinciden.
    aesgcm = AESGCM(clave_bytes)
    try:
        datos_planos = aesgcm.decrypt(nonce, criptograma, None)
    except InvalidTag as error_tag:
        raise ValueError("Fallo de autenticación GHASH: clave incorrecta o mensaje alterado.") from error_tag

    return datos_planos.decode("utf-8")


# ==============================================================================
# FUNCIONES CRIPTOGRÁFICAS: FERNET
# ==============================================================================

def generar_clave_fernet() -> str:
    """
    Genera una clave simétrica Fernet de 256 bits en Base64 URL-safe:
    128 bits para AES-128-CBC (PKCS7 + IV de 128 bits) y 128 bits para HMAC-SHA256.
    """
    return Fernet.generate_key().decode("utf-8")


def cifrar_fernet(texto_plano: str, clave_fernet: str) -> str:
    """
    Cifra un texto usando Fernet (AES-128-CBC + PKCS7 + IV aleatorio + HMAC-SHA256).
    """
    fernet = Fernet(clave_fernet.encode("utf-8"))
    token = fernet.encrypt(texto_plano.encode("utf-8"))
    return token.decode("utf-8")


def descifrar_fernet(token_fernet: str, clave_fernet: str) -> str:
    """
    Descifra y autentica un token Fernet. Lanza InvalidToken o ValueError si falla.
    """
    fernet = Fernet(clave_fernet.encode("utf-8"))
    datos_planos = fernet.decrypt(token_fernet.encode("utf-8"))
    return datos_planos.decode("utf-8")


# ==============================================================================
# UTILIDADES DE FORMATO PEM, REPORTES .TXT Y ARCHIVOS LOCALES
# ==============================================================================

def formatear_clave_pem(clave_texto: str, algoritmo: str) -> str:
    """
    Envuelve una clave simétrica en un bloque estándar PEM con encabezados
    `-----BEGIN ... SYMMETRIC KEY-----`.
    """
    etiqueta = "AES-256-GCM SYMMETRIC KEY" if algoritmo == "AES-256-GCM" else "FERNET SYMMETRIC KEY"
    clave_limpia = clave_texto.strip()
    lineas_cuerpo = [clave_limpia[i:i + 64] for i in range(0, len(clave_limpia), 64)]
    return (
        f"-----BEGIN {etiqueta}-----\n"
        + "\n".join(lineas_cuerpo)
        + f"\n-----END {etiqueta}-----\n"
    )


def extraer_clave_desde_pem(entrada_clave: str) -> str:
    """
    Extrae la clave Base64 ya sea que el usuario ingrese directamente el texto Base64
    o pegue un bloque completo en formato .pem.
    """
    texto = entrada_clave.strip()
    if "-----BEGIN" in texto and "-----END" in texto:
        lineas_validas = [
            linea.strip()
            for linea in texto.splitlines()
            if linea.strip() and not linea.strip().startswith("-----")
        ]
        return "".join(lineas_validas)
    return texto


def asegurar_carpeta_guardado() -> str:
    """Crea la carpeta `archivos_guardados/` si no existe y retorna su ruta."""
    os.makedirs(CARPETA_SALIDA, exist_ok=True)
    return os.path.abspath(CARPETA_SALIDA)


def construir_reporte_txt(registros: list) -> str:
    """Genera el contenido completo del reporte en texto plano (.txt)."""
    encabezado = [
        "REPORTE DE ENCRIPTACIÓN SIMÉTRICA (AES-256-GCM Y FERNET)",
        f"Generado: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        "",
    ]
    if not registros:
        return "\n".join(encabezado) + "No hay operaciones registradas en la sesión actual.\n"

    bloques = []
    for reg in registros:
        bloques.append(
            "\n".join([
                "=================================================================",
                f"Algoritmo                    : {reg['algoritmo']}",
                f"Fecha y hora                 : {reg['fecha']}",
                f"Clave secreta generada       : {reg['clave']}",
                f"Cantidad de caracteres orig. : {reg['caracteres']}",
                f"Mensaje encriptado           : {reg['encriptado']}",
                f"Mensaje desencriptado        : {reg['desencriptado']}",
                "=================================================================",
            ])
        )
    return "\n".join(encabezado) + "\n\n".join(bloques) + "\n"


# ==============================================================================
# INTERFAZ WEB HTML (CONSOLA INTERACTIVA)
# ==============================================================================

HTML_INTERFAZ = """<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Sistema de Encriptación Simétrica - AES-256-GCM y Fernet</title>
  <style>
    * { box-sizing: border-box; }
    body {
      margin: 0;
      padding: 20px;
      background: #121212;
      color: #e5e5e5;
      font-family: Consolas, "Courier New", monospace;
      font-size: 14px;
      line-height: 1.5;
    }
    .consola {
      max-width: 860px;
      margin: 0 auto;
      background: #1a1a1a;
      border: 1px solid #333;
      padding: 18px;
    }
    h1 {
      margin: 0 0 4px 0;
      font-size: 16px;
      color: #4ade80;
    }
    .subtitulo {
      margin: 0 0 14px 0;
      color: #9ca3af;
      font-size: 13px;
    }
    .bloque {
      border-top: 1px solid #2e2e2e;
      padding-top: 14px;
      margin-top: 14px;
    }
    .fila {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      margin-top: 8px;
      align-items: center;
    }
    button {
      font-family: inherit;
      font-size: 13px;
      padding: 7px 12px;
      background: #262626;
      color: #e5e5e5;
      border: 1px solid #444;
      cursor: pointer;
    }
    button:hover { background: #333; }
    button.activo {
      background: #14532d;
      border-color: #4ade80;
      color: #fff;
    }
    button.primario {
      background: #166534;
      border-color: #22c55e;
      color: #fff;
    }
    button.primario:hover { background: #15803d; }
    label {
      display: block;
      margin-bottom: 6px;
      color: #d1d5db;
    }
    textarea, input {
      width: 100%;
      font-family: inherit;
      font-size: 13px;
      padding: 8px;
      background: #111;
      color: #f3f4f6;
      border: 1px solid #3f3f46;
      margin-bottom: 10px;
    }
    textarea:focus, input:focus {
      outline: none;
      border-color: #4ade80;
    }
    .pantalla {
      background: #0d0d0d;
      border: 1px solid #2e2e2e;
      padding: 12px;
      min-height: 200px;
      max-height: 360px;
      overflow-y: auto;
      white-space: pre-wrap;
      word-break: break-word;
      font-size: 13px;
      color: #d4d4d8;
    }
    .estado-ok { color: #4ade80; margin-top: 6px; }
    .estado-err { color: #f87171; margin-top: 6px; }
    .oculto { display: none; }
  </style>
</head>
<body>
  <div class="consola">
    <h1>SISTEMA DE ENCRIPTACIÓN SIMÉTRICA</h1>
    <p class="subtitulo">Algoritmos: AES-256-GCM (Nonce 96b + GHASH 128b) y Fernet (AES-128-CBC + HMAC-SHA256)</p>

    <!-- Selector de algoritmo y salida -->
    <div class="bloque">
      <div>Menú de algoritmo:</div>
      <div class="fila">
        <button id="opt-aes" type="button" class="activo">[1] AES-256-GCM</button>
        <button id="opt-fernet" type="button">[2] Fernet</button>
        <button id="opt-salir" type="button">[3] Salir (limpiar sesión)</button>
      </div>
    </div>

    <!-- Selector de modo -->
    <div class="bloque">
      <div>Modo de operación:</div>
      <div class="fila">
        <button id="modo-encriptar" type="button" class="activo">Modo Encriptar</button>
        <button id="modo-descifrar" type="button">Modo Descifrar</button>
      </div>
    </div>

    <!-- Panel Modo Encriptar -->
    <div id="panel-encriptar" class="bloque">
      <label for="input-texto">&gt; Texto a encriptar (<span id="label-algo-enc">AES-256-GCM</span>):</label>
      <textarea id="input-texto" rows="3" placeholder="Ingrese el mensaje original..."></textarea>
      <div class="fila">
        <button id="btn-encriptar" type="button" class="primario">Encriptar y Desencriptar</button>
        <button id="btn-exportar-txt" type="button">Guardar y Descargar .txt</button>
        <button id="btn-exportar-pem" type="button">Guardar y Descargar Clave .pem</button>
      </div>
      <div id="error-enc" class="estado-err oculto"></div>
    </div>

    <!-- Panel Modo Descifrar -->
    <div id="panel-descifrar" class="bloque oculto">
      <label for="input-clave-ext">&gt; Clave externa (Base64 o bloque .pem) para <span id="label-algo-dec">AES-256-GCM</span>:</label>
      <textarea id="input-clave-ext" rows="3" placeholder="Pegue la clave en Base64 o el bloque -----BEGIN ... SYMMETRIC KEY-----"></textarea>
      <label for="input-cripto-ext">&gt; Mensaje encriptado:</label>
      <textarea id="input-cripto-ext" rows="3" placeholder="Pegue el criptograma en Base64 o token Fernet..."></textarea>
      <div class="fila">
        <button id="btn-descifrar" type="button" class="primario">Descifrar Mensaje</button>
      </div>
      <div id="error-dec" class="estado-err oculto"></div>
    </div>

    <!-- Consola de salida -->
    <div class="bloque">
      <label>&gt; Consola de resultados:</label>
      <div id="consola-salida" class="pantalla">Sistema listo. Seleccione algoritmo y modo para comenzar.</div>
    </div>
  </div>

  <script>
    let algoritmoActual = 'AES-256-GCM';
    let modoActual = 'ENCRIPTAR';
    let ultimaClave = '';
    let ultimoAlgoritmo = 'AES-256-GCM';

    const elOptAes = document.getElementById('opt-aes');
    const elOptFernet = document.getElementById('opt-fernet');
    const elOptSalir = document.getElementById('opt-salir');
    const elModoEnc = document.getElementById('modo-encriptar');
    const elModoDec = document.getElementById('modo-descifrar');
    const elPanelEnc = document.getElementById('panel-encriptar');
    const elPanelDec = document.getElementById('panel-descifrar');
    const elLabelEnc = document.getElementById('label-algo-enc');
    const elLabelDec = document.getElementById('label-algo-dec');
    const elSalida = document.getElementById('consola-salida');
    const elErrorEnc = document.getElementById('error-enc');
    const elErrorDec = document.getElementById('error-dec');

    function seleccionarAlgoritmo(algo) {
      algoritmoActual = algo;
      elOptAes.classList.toggle('activo', algo === 'AES-256-GCM');
      elOptFernet.classList.toggle('activo', algo === 'FERNET');
      const nombre = algo === 'AES-256-GCM' ? 'AES-256-GCM' : 'Fernet';
      elLabelEnc.textContent = nombre;
      elLabelDec.textContent = nombre;
    }

    function seleccionarModo(modo) {
      modoActual = modo;
      elModoEnc.classList.toggle('activo', modo === 'ENCRIPTAR');
      elModoDec.classList.toggle('activo', modo === 'DESCIFRAR');
      elPanelEnc.classList.toggle('oculto', modo !== 'ENCRIPTAR');
      elPanelDec.classList.toggle('oculto', modo !== 'DESCIFRAR');
    }

    function imprimirConsola(texto) {
      if (elSalida.textContent.startsWith('Sistema listo.') || elSalida.textContent.startsWith('Sesión limpiada.')) {
        elSalida.textContent = '';
      }
      elSalida.textContent += (elSalida.textContent ? '\\n\\n' : '') + texto;
      elSalida.scrollTop = elSalida.scrollHeight;
    }

    function descargarArchivo(nombre, contenido) {
      const blob = new Blob([contenido], { type: 'text/plain;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const enlace = document.createElement('a');
      enlace.href = url;
      enlace.download = nombre;
      document.body.appendChild(enlace);
      enlace.click();
      document.body.removeChild(enlace);
      URL.revokeObjectURL(url);
    }

    elOptAes.addEventListener('click', () => seleccionarAlgoritmo('AES-256-GCM'));
    elOptFernet.addEventListener('click', () => seleccionarAlgoritmo('FERNET'));
    elModoEnc.addEventListener('click', () => seleccionarModo('ENCRIPTAR'));
    elModoDec.addEventListener('click', () => seleccionarModo('DESCIFRAR'));

    elOptSalir.addEventListener('click', async () => {
      await fetch('/api/salir', { method: 'POST' });
      ultimaClave = '';
      document.getElementById('input-texto').value = '';
      document.getElementById('input-clave-ext').value = '';
      document.getElementById('input-cripto-ext').value = '';
      elErrorEnc.classList.add('oculto');
      elErrorDec.classList.add('oculto');
      elSalida.textContent = 'Sesión limpiada. El servidor continúa activo.';
    });

    document.getElementById('btn-encriptar').addEventListener('click', async () => {
      elErrorEnc.classList.add('oculto');
      const texto = document.getElementById('input-texto').value;
      if (!texto.trim()) {
        elErrorEnc.textContent = 'Error: debe ingresar un texto no vacío para encriptar.';
        elErrorEnc.classList.remove('oculto');
        return;
      }

      const resp = await fetch('/api/encriptar', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ algoritmo: algoritmoActual, texto })
      });
      const data = await resp.json();

      if (!resp.ok) {
        elErrorEnc.textContent = data.error || 'Error al encriptar.';
        elErrorEnc.classList.remove('oculto');
        return;
      }

      ultimaClave = data.clave;
      ultimoAlgoritmo = data.algoritmo;

      const bloque = [
        '-----------------------------------------------------------------',
        `[MODO ENCRIPTAR] ${data.algoritmo} (${data.fecha})`,
        `Clave secreta generada       : ${data.clave}`,
        `Cantidad de caracteres orig. : ${data.caracteres}`,
        `Mensaje encriptado           : ${data.encriptado}`,
        `Mensaje desencriptado        : ${data.desencriptado}`,
        '-----------------------------------------------------------------'
      ].join('\\n');

      imprimirConsola(bloque);
    });

    document.getElementById('btn-descifrar').addEventListener('click', async () => {
      elErrorDec.classList.add('oculto');
      const clave = document.getElementById('input-clave-ext').value;
      const criptograma = document.getElementById('input-cripto-ext').value;

      if (!clave.trim() || !criptograma.trim()) {
        elErrorDec.textContent = 'Error: ingrese la clave y el mensaje encriptado.';
        elErrorDec.classList.remove('oculto');
        return;
      }

      const resp = await fetch('/api/descifrar', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ algoritmo: algoritmoActual, clave, criptograma })
      });
      const data = await resp.json();

      if (!resp.ok) {
        elErrorDec.textContent = data.error || 'No se pudo descifrar el mensaje.';
        elErrorDec.classList.remove('oculto');
        return;
      }

      const bloque = [
        '-----------------------------------------------------------------',
        `[MODO DESCIFRAR] ${data.algoritmo} (${data.fecha})`,
        `Mensaje recuperado           : ${data.desencriptado}`,
        '-----------------------------------------------------------------'
      ].join('\\n');

      imprimirConsola(bloque);
    });

    document.getElementById('btn-exportar-txt').addEventListener('click', async () => {
      const resp = await fetch('/api/exportar_txt', { method: 'POST' });
      const data = await resp.json();
      if (!resp.ok) {
        elErrorEnc.textContent = data.error || 'Error al exportar .txt.';
        elErrorEnc.classList.remove('oculto');
        return;
      }
      descargarArchivo(data.nombre_archivo, data.contenido);
      imprimirConsola(`> Reporte guardado localmente en ${data.ruta_local} y descargado.`);
    });

    document.getElementById('btn-exportar-pem').addEventListener('click', async () => {
      elErrorEnc.classList.add('oculto');
      if (!ultimaClave) {
        elErrorEnc.textContent = 'Primero genere una clave encriptando un mensaje.';
        elErrorEnc.classList.remove('oculto');
        return;
      }
      const resp = await fetch('/api/exportar_pem', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ clave: ultimaClave, algoritmo: ultimoAlgoritmo })
      });
      const data = await resp.json();
      if (!resp.ok) {
        elErrorEnc.textContent = data.error || 'Error al exportar .pem.';
        elErrorEnc.classList.remove('oculto');
        return;
      }
      descargarArchivo(data.nombre_archivo, data.contenido);
      imprimirConsola(`> Clave .pem guardada localmente en ${data.ruta_local} y descargada.`);
    });
  </script>
</body>
</html>
"""


# ==============================================================================
# SERVIDOR HTTP (http.server)
# ==============================================================================

class ManejadorEncriptacion(BaseHTTPRequestHandler):
    """Manejador HTTP para la interfaz web y los endpoints de encriptación."""

    def _enviar_json(self, codigo: int, payload: dict) -> None:
        cuerpo = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(codigo)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(cuerpo)))
        self.end_headers()
        self.wfile.write(cuerpo)

    def _leer_json(self) -> dict:
        longitud = int(self.headers.get("Content-Length", 0))
        if longitud <= 0:
            return {}
        cuerpo = self.rfile.read(longitud).decode("utf-8")
        return json.loads(cuerpo)

    def log_message(self, format: str, *args) -> None:
        """Registra peticiones en consola de forma limpia."""
        print(f"[{datetime.now().strftime('%H:%M:%S')}] {self.address_string()} - {format % args}")

    def do_GET(self) -> None:
        if self.path == "/" or self.path.startswith("/?"):
            html_bytes = HTML_INTERFAZ.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html_bytes)))
            self.end_headers()
            self.wfile.write(html_bytes)
        else:
            self._enviar_json(404, {"error": "Ruta no encontrada."})

    def do_POST(self) -> None:
        try:
            datos = self._leer_json()
        except ValueError:
            self._enviar_json(400, {"error": "JSON inválido en la solicitud."})
            return

        if self.path == "/api/encriptar":
            algoritmo = datos.get("algoritmo", "AES-256-GCM")
            texto = datos.get("texto", "")
            if not texto.strip():
                self._enviar_json(400, {"error": "El texto a encriptar no puede estar vacío."})
                return

            try:
                if algoritmo == "AES-256-GCM":
                    clave = generar_clave_aes_gcm()
                    encriptado = cifrar_aes_gcm(texto, clave)
                    desencriptado = descifrar_aes_gcm(encriptado, clave)
                    nombre = "AES-256-GCM"
                else:
                    clave = generar_clave_fernet()
                    encriptado = cifrar_fernet(texto, clave)
                    desencriptado = descifrar_fernet(encriptado, clave)
                    nombre = "Fernet"

                registro = {
                    "algoritmo": nombre,
                    "fecha": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "clave": clave,
                    "caracteres": len(texto),
                    "encriptado": encriptado,
                    "desencriptado": desencriptado,
                }
                with BLOQUEO_SESION:
                    SESION_ACTUAL.append(registro)

                self._enviar_json(200, registro)
            except ValueError as error_val:
                self._enviar_json(400, {"error": f"Error de validación: {error_val}"})

        elif self.path == "/api/descifrar":
            algoritmo = datos.get("algoritmo", "AES-256-GCM")
            clave_bruta = datos.get("clave", "")
            criptograma = datos.get("criptograma", "").strip()

            if not clave_bruta.strip() or not criptograma:
                self._enviar_json(400, {"error": "Debe proporcionar la clave y el criptograma."})
                return

            try:
                clave_limpia = extraer_clave_desde_pem(clave_bruta)
                if algoritmo == "AES-256-GCM":
                    desencriptado = descifrar_aes_gcm(criptograma, clave_limpia)
                    nombre = "AES-256-GCM"
                else:
                    desencriptado = descifrar_fernet(criptograma, clave_limpia)
                    nombre = "Fernet"

                self._enviar_json(200, {
                    "algoritmo": nombre,
                    "fecha": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "desencriptado": desencriptado,
                })
            except InvalidToken:
                self._enviar_json(400, {"error": "InvalidToken: clave Fernet incorrecta o token inválido/alterado."})
            except ValueError as error_val:
                self._enviar_json(400, {"error": f"ValueError: {error_val}"})

        elif self.path == "/api/salir":
            with BLOQUEO_SESION:
                SESION_ACTUAL.clear()
            self._enviar_json(200, {"estado": "Sesión limpiada correctamente."})

        elif self.path == "/api/exportar_txt":
            carpeta = asegurar_carpeta_guardado()
            with BLOQUEO_SESION:
                contenido = construir_reporte_txt(list(SESION_ACTUAL))
            nombre_archivo = f"reporte_encriptacion_{int(time.time())}.txt"
            ruta_local = os.path.join(carpeta, nombre_archivo)
            with open(ruta_local, "w", encoding="utf-8") as archivo:
                archivo.write(contenido)
            self._enviar_json(200, {
                "nombre_archivo": nombre_archivo,
                "ruta_local": os.path.join(CARPETA_SALIDA, nombre_archivo),
                "contenido": contenido,
            })

        elif self.path == "/api/exportar_pem":
            clave = datos.get("clave", "").strip()
            algoritmo = datos.get("algoritmo", "AES-256-GCM")
            if not clave:
                self._enviar_json(400, {"error": "No hay clave disponible para exportar."})
                return
            carpeta = asegurar_carpeta_guardado()
            contenido_pem = formatear_clave_pem(clave, algoritmo)
            prefijo = "aes256gcm" if algoritmo == "AES-256-GCM" else "fernet"
            nombre_archivo = f"clave_{prefijo}_{int(time.time())}.pem"
            ruta_local = os.path.join(carpeta, nombre_archivo)
            with open(ruta_local, "w", encoding="utf-8") as archivo:
                archivo.write(contenido_pem)
            self._enviar_json(200, {
                "nombre_archivo": nombre_archivo,
                "ruta_local": os.path.join(CARPETA_SALIDA, nombre_archivo),
                "contenido": contenido_pem,
            })

        else:
            self._enviar_json(404, {"error": "Endpoint no encontrado."})


def obtener_puerto_disponible(puerto_preferido: int = 8000) -> int:
    """Verifica si un puerto está libre en localhost o asigna uno disponible."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        if s.connect_ex(("127.0.0.1", puerto_preferido)) != 0:
            return puerto_preferido
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def iniciar_servidor() -> None:
    """Inicia el servidor HTTP en localhost o en el puerto asignado por la nube."""
    en_nube = "PORT" in os.environ
    puerto = int(os.environ["PORT"]) if en_nube else obtener_puerto_disponible(8000)
    host = "0.0.0.0"

    servidor = ThreadingHTTPServer((host, puerto), ManejadorEncriptacion)
    url_local = f"http://127.0.0.1:{puerto}"

    print("=" * 60)
    print(f"Servidor iniciado en {host}:{puerto}")
    if not en_nube:
        print(f"Abriendo interfaz web en {url_local}")
        threading.Timer(0.8, lambda: webbrowser.open(url_local)).start()
    print("Presiona Ctrl+C para detener el servidor.")
    print("=" * 60)

    try:
        servidor.serve_forever()
    except KeyboardInterrupt:
        print("\nServidor detenido por el usuario.")
    finally:
        servidor.server_close()


if __name__ == "__main__":
    iniciar_servidor()