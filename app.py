"""
TiendaSegura - Aplicación web INTENCIONALMENTE VULNERABLE
OCY1102 Ciberseguridad en Desarrollo - Evaluación Parcial 3 - Duoc UC

ADVERTENCIA: Este código contiene vulnerabilidades a propósito con fines
educativos. Ejecútalo solo en tu equipo o en un contenedor local.
NUNCA lo publiques en Internet ni lo uses como base de un sistema real.
"""
import base64
import binascii
import ipaddress
import json
import logging
import os
import re
import secrets
import shutil
import socket
import sqlite3

import subprocess 
import time
from collections import defaultdict, deque
from functools import wraps
from urllib.parse import urlparse

import requests
from flask import Flask, abort, g, make_response, redirect, render_template_string, request, session
from markupsafe import escape
from prometheus_client import Counter
from prometheus_flask_exporter import PrometheusMetrics
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.serving import WSGIRequestHandler

app = Flask(__name__)

# ---------------------------------------------------------------------------
# Configuración
# ---------------------------------------------------------------------------
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("COOKIE_SECURE", "0") == "1"
app.config["PERMANENT_SESSION_LIFETIME"] = 1800
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024

app.config["DEBUG"] = os.environ.get("FLASK_DEBUG", "0") == "1"

DB_PATH = os.path.join(os.path.dirname(__file__), "data", "tienda.db")
FACTURAS_DIR = os.path.join(os.path.dirname(__file__), "data", "facturas")

ADMIN_USER = "admin"
ADMIN_PASS = "admin123"
API_KEY_PAGOS = "sk_live_51HxDuocFakeKey9f8e7d6c5b4a3"

PREVIEW_ALLOWED_HOSTS = {
    h.strip().lower()
    for h in os.environ.get("PREVIEW_ALLOWED_HOSTS", "images.tiendasegura.cl,cdn.tiendasegura.cl").split(",")
    if h.strip()
}

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
log = logging.getLogger("tiendasegura")


metrics = PrometheusMetrics(app)
metrics.info("tiendasegura_info", "Información de la aplicación", version="1.1.0-seguro")
LOGIN_OK = Counter("tiendasegura_login_exitoso_total", "Logins exitosos")
LOGIN_FAIL = Counter("tiendasegura_login_fallido_total", "Logins fallidos")

EVENTO_SEGURIDAD = Counter(
    "tiendasegura_evento_seguridad_total", "Eventos de seguridad detectados", ["tipo"]
)


PATRONES_ATAQUE = {
    "sqli": re.compile(r"('|\")\s*(or|and)\s|union\s+select|--|;\s*drop\s|sleep\(", re.I),
    "xss": re.compile(r"<\s*script|javascript:|on\w+\s*=|<\s*img|<\s*svg", re.I),
    "path_traversal": re.compile(r"\.\./|\.\.\\|%2e%2e|/etc/passwd", re.I),
    "cmd_injection": re.compile(r"[;&|`]|\$\(", re.I),
}


def registrar_evento(tipo, detalle=""):
    EVENTO_SEGURIDAD.labels(tipo=tipo).inc()
    ip = request.remote_addr if request else "-"
    ruta = request.path if request else "-"
    detalle = str(detalle).replace("\n", " ").replace("\r", " ")[:120]
    log.warning("EVENTO_SEGURIDAD tipo=%s ip=%s ruta=%s detalle=%s", tipo, ip, ruta, detalle)


# ---------------------------------------------------------------------------
# Base de datos
# ---------------------------------------------------------------------------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db

def sqlite3_connect():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def enmascarar_tarjeta(numero):
    # [FIX-20] No se almacena el número completo de tarjeta (PCI DSS)
    return "**** **** **** " + numero[-4:]


def init_db():
    os.makedirs(FACTURAS_DIR, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.executescript(
        """
        DROP TABLE IF EXISTS usuarios;
        DROP TABLE IF EXISTS productos;
        DROP TABLE IF EXISTS comentarios;
        CREATE TABLE usuarios (id INTEGER PRIMARY KEY, usuario TEXT, password TEXT,
                               email TEXT, rut TEXT, tarjeta TEXT, rol TEXT);
        CREATE TABLE productos (id INTEGER PRIMARY KEY, nombre TEXT, precio INTEGER);
        CREATE TABLE comentarios (id INTEGER PRIMARY KEY, autor TEXT, texto TEXT);
        """
    )
    usuarios = [
        (1, ADMIN_USER, generate_password_hash(ADMIN_PASS), "admin@tiendasegura.cl", "11.111.111-1",
         enmascarar_tarjeta("4111111111111111"), "admin"),
        (2, "jperez", generate_password_hash("123456"), "jperez@correo.cl", "12.345.678-9",
         enmascarar_tarjeta("5500000000000004"), "cliente"),
        (3, "mgonzalez", generate_password_hash("password"), "mgonzalez@correo.cl", "9.876.543-2",
         enmascarar_tarjeta("340000000000009"), "cliente"),
    ]
    c.executemany("INSERT INTO usuarios VALUES (?,?,?,?,?,?,?)", usuarios)
    productos = [
        (1, "Zapatilla Running", 49990),
        (2, "Zapato Formal", 59990),
        (3, "Sandalia Verano", 19990),
        (4, "Bota Trekking", 89990),
    ]
    c.executemany("INSERT INTO productos VALUES (?,?,?)", productos)
    conn.commit()
    conn.close()
    for i in (1, 2, 3):
        with open(os.path.join(FACTURAS_DIR, f"factura_{i}.txt"), "w") as f:
            f.write(f"Factura N° {1000 + i} - TiendaSegura\n")

# ---------------------------------------------------------------------------
# Seguridad transversal: CSRF, cabeceras, control de acceso, rate limiting
# ---------------------------------------------------------------------------
def csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return session["csrf_token"]


def campo_csrf():
    return f'<input type="hidden" name="csrf_token" value="{escape(csrf_token())}">'


@app.before_request
def controles_previos():
    for valor in list(request.args.values()) + list(request.form.values()):
        for tipo, patron in PATRONES_ATAQUE.items():
            if patron.search(valor):
                registrar_evento("patron_" + tipo, valor)
                break
    if request.method == "POST":
        enviado = request.form.get("csrf_token", "")
        esperado = session.get("csrf_token", "")
        if not esperado or not secrets.compare_digest(enviado, esperado):
            registrar_evento("csrf_invalido")
            abort(400)


@app.after_request
def cabeceras_seguridad(resp):
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; "
        "object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
    )
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"
    resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    resp.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    resp.headers["Cross-Origin-Embedder-Policy"] = "require-corp"
    resp.headers["Cache-Control"] = "no-store"
    return resp


def login_requerido(f):
    @wraps(f)
    def envoltura(*args, **kwargs):
        if "id" not in session:
            registrar_evento("acceso_no_autenticado")
            return redirect("/login")
        return f(*args, **kwargs)

    return envoltura


def admin_requerido(f):
    @wraps(f)
    def envoltura(*args, **kwargs):
        if session.get("rol") != "admin":
            registrar_evento("acceso_denegado")
            return pagina("<p>Acceso denegado</p>"), 403
        return f(*args, **kwargs)

    return envoltura


MAX_INTENTOS = 5
VENTANA_SEG = 300
_intentos_fallidos = defaultdict(deque)


def bloqueado(clave):
    ahora = time.time()
    cola = _intentos_fallidos[clave]
    while cola and ahora - cola[0] > VENTANA_SEG:
        cola.popleft()
    return len(cola) >= MAX_INTENTOS
# ---------------------------------------------------------------------------
# Plantillas
# ---------------------------------------------------------------------------
BASE = """
<!doctype html><html lang="es"><head><meta charset="utf-8"><title>TiendaSegura</title></head>
<body>
<h1>TiendaSegura</h1>
<nav><a href="/">Inicio</a> | <a href="/buscar">Buscar</a> | <a href="/comentarios">Comentarios</a> |
<a href="/diagnostico">Diagnóstico</a> | <a href="/preferencias">Preferencias</a> |
<a href="/vista-previa">Vista previa</a> | <a href="/login">Login</a> | <a href="/logout">Salir</a></nav>
<hr>
{{ contenido | safe }}
</body></html>
"""


def pagina(html):
    return render_template_string(BASE, contenido=html)


# ---------------------------------------------------------------------------
# Rutas
# ---------------------------------------------------------------------------
@app.route("/")
def inicio():
    usuario = session.get("usuario", "visitante")
    return pagina(f"<p>Bienvenido, {usuario}.</p><p>Tu tienda de calzado favorita.</p>")


@app.route("/health")
def health():
    return {"status": "ok"}


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return pagina(
            f"""<form method="post">{campo_csrf()}
            Usuario: <input name="usuario" maxlength="50"><br>
            Contraseña: <input name="password" type="password" maxlength="128"><br>
            <button>Ingresar</button></form>"""
        )

    usuario = request.form.get("usuario", "")[:50]
    password = request.form.get("password", "")[:128]
    clave = request.remote_addr or "desconocido"

    if bloqueado(clave):
        registrar_evento("login_bloqueado", usuario)
        return pagina("<p>Demasiados intentos. Espera unos minutos.</p>"), 429

    fila = get_db().execute("SELECT * FROM usuarios WHERE usuario = ?", (usuario,)).fetchone()

    if fila and check_password_hash(fila["password"], password):
        LOGIN_OK.inc()
        _intentos_fallidos.pop(clave, None)
        session.clear()
        session["usuario"] = fila["usuario"]
        session["id"] = fila["id"]
        session["rol"] = fila["rol"]
        log.info("Login exitoso usuario=%s ip=%s", fila["usuario"], clave)
        resp = make_response(redirect(f"/perfil/{fila['id']}"))
        resp.set_cookie(
            "recordar_usuario", fila["usuario"], httponly=True, samesite="Lax",
            secure=app.config["SESSION_COOKIE_SECURE"], max_age=7 * 24 * 3600,
        )
        return resp

    LOGIN_FAIL.inc()
    _intentos_fallidos[clave].append(time.time())
    log.warning("Login fallido usuario=%s ip=%s", str(usuario).replace("\n", " "), clave)
    return pagina("<p>Usuario o contraseña incorrecta.</p>"), 401


@app.route("/logout")
def logout():
    session.clear()
    resp = make_response(redirect("/"))
    resp.delete_cookie("recordar_usuario")
    return resp

@app.route("/perfil/<int:user_id>")
@login_requerido
def perfil(user_id):
    
    if session.get("id") != user_id and session.get("rol") != "admin":
        registrar_evento("idor_bloqueado", f"id={user_id}")
        return pagina("<p>Acceso denegado</p>"), 403
    fila = get_db().execute("SELECT * FROM usuarios WHERE id = ?", (user_id,)).fetchone()
    if not fila:
        return pagina("<p>No existe.</p>"), 404
    return pagina(
        f"<h2>Perfil de {escape(fila['usuario'])}</h2>"
        f"<p>Email: {escape(fila['email'])}</p><p>RUT: {escape(fila['rut'])}</p>"
        f"<p>Tarjeta: {escape(fila['tarjeta'])}</p><p>Rol: {escape(fila['rol'])}</p>"
        f"<p><a href='/factura?archivo=factura_{int(fila['id'])}.txt'>Ver factura</a></p>"
    )


@app.route("/buscar")
def buscar():
    q = request.args.get("q", "")[:50]
    patron = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
    filas = get_db().execute(
        "SELECT nombre, precio FROM productos WHERE nombre LIKE ? ESCAPE '\\'", (patron,)
    ).fetchall()
    items = "".join(f"<li>{escape(f['nombre'])} - ${int(f['precio'])}</li>" for f in filas)
    return pagina(
        f"""<form><input name="q" value="{escape(q)}" maxlength="50"><button>Buscar</button></form>
        <p>Resultados para: {escape(q)}</p><ul>{items}</ul>"""
    )


@app.route("/comentarios", methods=["GET", "POST"])
def comentarios():
    db = get_db()
    if request.method == "POST":
        autor = request.form.get("autor", "anónimo")[:50] or "anónimo"
        texto = request.form.get("texto", "")[:500]
        db.execute("INSERT INTO comentarios (autor, texto) VALUES (?, ?)", (autor, texto))
        db.commit()
    filas = db.execute("SELECT autor, texto FROM comentarios").fetchall()
    lista = "".join(f"<li><b>{escape(f['autor'])}</b>: {escape(f['texto'])}</li>" for f in filas)
    return pagina(
        f"""<form method="post">{campo_csrf()}Nombre: <input name="autor" maxlength="50"><br>
        Comentario: <textarea name="texto" maxlength="500"></textarea><br><button>Publicar</button></form>
        <ul>{lista}</ul>"""
    )

HOST_VALIDO = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")

@app.route("/diagnostico")
@admin_requerido
def diagnostico():
    host = request.args.get("host")
    if not host:
        return pagina('<form>Host a verificar: <input name="host" maxlength="253"><button>Ping</button></form>')
    if not HOST_VALIDO.match(host):
        registrar_evento("host_invalido", host)
        return pagina("<p>Host inválido.</p>"), 400
    opcion = "-n" if os.name == "nt" else "-c"
    ping = shutil.which("ping")
    if not ping:
        return pagina("<p>Diagnóstico no disponible.</p>"), 503
    try:
        salida = subprocess.run(
            [ping, opcion, "1", host], capture_output=True, timeout=10, check=False
        ).stdout.decode(errors="ignore")
    except (OSError, subprocess.TimeoutExpired):
        salida = "No fue posible ejecutar el diagnóstico."
    return pagina(f"<pre>{escape(salida)}</pre>")



FACTURA_VALIDA = re.compile(r"^factura_(\d+)\.txt$")


@app.route("/factura")
@login_requerido
def factura():
    archivo = request.args.get("archivo", "")
    m = FACTURA_VALIDA.match(archivo)
    if not m:
        registrar_evento("path_traversal", archivo)
        return pagina("<p>Archivo inválido.</p>"), 400
    if int(m.group(1)) != session.get("id") and session.get("rol") != "admin":
        registrar_evento("idor_bloqueado", archivo)
        return pagina("<p>Acceso denegado</p>"), 403
    base = os.path.realpath(FACTURAS_DIR)
    ruta = os.path.realpath(os.path.join(base, archivo))
    if os.path.commonpath([base, ruta]) != base or not os.path.isfile(ruta):
        return pagina("<p>No existe.</p>"), 404
    with open(ruta, encoding="utf-8") as f:
        return pagina(f"<pre>{escape(f.read())}</pre>")



PREFS_PERMITIDAS = {"tema": {"claro", "oscuro"}, "idioma": {"es", "en"}}


@app.route("/preferencias", methods=["GET", "POST"])
def preferencias():
    if request.method == "POST":
        datos = request.form.get("datos", "")
        try:
            prefs = json.loads(base64.b64decode(datos, validate=True).decode("utf-8"))
            if not isinstance(prefs, dict) or any(
                k not in PREFS_PERMITIDAS or v not in PREFS_PERMITIDAS[k] for k, v in prefs.items()
            ):
                raise ValueError("preferencias no permitidas")
        except (ValueError, binascii.Error, UnicodeDecodeError, TypeError):
            registrar_evento("deserializacion_rechazada")
            return pagina("<p>Formato de preferencias inválido.</p>"), 400
        return pagina(f"<p>Preferencias importadas: {escape(prefs)}</p>")
    ejemplo = base64.b64encode(json.dumps({"tema": "oscuro", "idioma": "es"}).encode()).decode()
    return pagina(
        f"""<form method="post">{campo_csrf()}Pega tus preferencias exportadas:<br>
        <textarea name="datos" cols="60">{escape(ejemplo)}</textarea><br><button>Importar</button></form>"""
    )

def ip_es_publica(hostname):
    try:
        direcciones = {info[4][0] for info in socket.getaddrinfo(hostname, 443)}
    except socket.gaierror:
        return False
    return all(ipaddress.ip_address(ip).is_global for ip in direcciones)



@app.route("/vista-previa")
def vista_previa():
    url = request.args.get("url", "")
    if not url:
        return pagina('<form>URL de imagen del producto: <input name="url"><button>Ver</button></form>')
    partes = urlparse(url)
    host = (partes.hostname or "").lower()
    if partes.scheme != "https" or host not in PREVIEW_ALLOWED_HOSTS or not ip_es_publica(host):
        registrar_evento("ssrf_bloqueado", url)
        return pagina("<p>URL no permitida.</p>"), 400
    try:
        r = requests.get(url, timeout=5, allow_redirects=False, stream=True)
        tipo = r.headers.get("Content-Type", "")
        r.close()
    except requests.RequestException:
        return pagina("<p>No se pudo obtener la imagen.</p>"), 502
    return pagina(f"<p>Código {int(r.status_code)} - Tipo: {escape(tipo)}</p>")


@app.route("/admin/usuarios")
@admin_requerido
def admin_usuarios():
    filas = get_db().execute("SELECT id, usuario, email, rol FROM usuarios").fetchall()
    lista = "".join(f"<li>{escape(dict(f))}</li>" for f in filas)
    return pagina(f"<h2>Usuarios</h2><ul>{lista}</ul>")


@app.route("/api/pagos/config")
@admin_requerido
def config_pagos():
    enmascarada = (API_KEY_PAGOS[:7] + "****" + API_KEY_PAGOS[-4:]) if len(API_KEY_PAGOS) > 12 else "no configurada"
    return {"api_key": enmascarada, "ambiente": "produccion"}


@app.errorhandler(404)
def no_encontrado(_e):
    return pagina("<p>Página no encontrada.</p>"), 404


@app.errorhandler(500)
def error_interno(_e):
    return pagina("<p>Error interno.</p>"), 500


class ManejadorSinVersion(WSGIRequestHandler):
    def version_string(self):
        return "TiendaSegura"


if __name__ == "__main__":
    init_db()
    app.run(host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", "5000")),
            debug=app.config["DEBUG"], request_handler=ManejadorSinVersion)
