"""
Pruebas automatizadas de TiendaSegura.

- Pruebas funcionales: la tienda debe seguir funcionando.
- Pruebas de regresión de seguridad: cada vulnerabilidad corregida tiene un test
  que la explota. Contra el app.py ORIGINAL estos tests fallan (vulnerabilidad
  presente); contra el app.py CORREGIDO pasan (vulnerabilidad mitigada).
"""
import base64
import hashlib
import logging
import os
import pickle
import re

CSRF_RE = re.compile(r'name="csrf_token" value="([^"]+)"')


def enviar_form(client, url, datos):
    """Hace GET para obtener el token CSRF (si existe) y luego POST."""
    html = client.get(url).get_data(as_text=True)
    m = CSRF_RE.search(html)
    if m:
        datos = dict(datos, csrf_token=m.group(1))
    return client.post(url, data=datos)


def login(client, usuario, password):
    return enviar_form(client, "/login", {"usuario": usuario, "password": password})


# ---------------------------------------------------------------- funcionales
def test_health(client):
    r = client.get("/health")
    assert r.status_code == 200 and r.get_json() == {"status": "ok"}


def test_inicio(client):
    assert "Bienvenido" in client.get("/").get_data(as_text=True)


def test_login_valido(client):
    r = login(client, "jperez", "123456")
    assert r.status_code == 302 and "/perfil/2" in r.headers["Location"]


def test_login_invalido(client):
    assert login(client, "jperez", "malaclave").status_code == 401


def test_buscar_funciona(client):
    assert "Zapatilla Running" in client.get("/buscar?q=Zapa").get_data(as_text=True)


def test_comentario_publicado(client):
    r = enviar_form(client, "/comentarios", {"autor": "Ana", "texto": "Muy buen calzado"})
    assert "Muy buen calzado" in r.get_data(as_text=True)


def test_preferencias_validas(client):
    html = client.get("/preferencias").get_data(as_text=True)
    ejemplo = re.search(r'<textarea name="datos" cols="60">([^<]+)</textarea>', html).group(1)
    r = enviar_form(client, "/preferencias", {"datos": ejemplo})
    assert r.status_code == 200 and "oscuro" in r.get_data(as_text=True)


def test_perfil_propio(client):
    login(client, "jperez", "123456")
    assert "jperez@correo.cl" in client.get("/perfil/2").get_data(as_text=True)


# ------------------------------------------------ regresión de seguridad
def test_sqli_login_bypass(client):
    """CWE-89: ' -- permite entrar como admin sin contraseña."""
    r = login(client, "admin' -- ", "cualquiera")
    assert r.status_code != 302, "SQL Injection en /login permitió el acceso"


def test_sqli_buscar(client):
    """CWE-89: UNION SELECT en /buscar filtra usuarios y hashes."""
    r = client.get("/buscar?q=' UNION SELECT usuario, password FROM usuarios -- ")
    assert "jperez" not in r.get_data(as_text=True), "SQL Injection en /buscar"


def test_xss_reflejado_buscar(client):
    """CWE-79: XSS reflejado en /buscar."""
    r = client.get("/buscar?q=<script>alert(1)</script>")
    assert "<script>alert(1)</script>" not in r.get_data(as_text=True)


def test_xss_reflejado_login(client):
    """CWE-79: XSS reflejado en el mensaje de error de /login."""
    r = login(client, "<script>alert(2)</script>", "x")
    assert "<script>alert(2)</script>" not in r.get_data(as_text=True)


def test_xss_almacenado_comentarios(client):
    """CWE-79: XSS almacenado en /comentarios."""
    enviar_form(client, "/comentarios", {"autor": "x", "texto": "<script>alert(3)</script>"})
    assert "<script>alert(3)</script>" not in client.get("/comentarios").get_data(as_text=True)


def test_inyeccion_comandos_anonimo(client):
    """CWE-78: inyección de comandos del SO en /diagnostico."""
    r = client.get("/diagnostico?host=127.0.0.1;echo INYEC''TADO_42")
    assert "INYECTADO_42" not in r.get_data(as_text=True), "Command Injection en /diagnostico"


def test_inyeccion_comandos_admin(client):
    """CWE-78: incluso un admin no puede inyectar comandos."""
    login(client, "admin", os.environ["ADMIN_PASSWORD"])
    r = client.get("/diagnostico?host=127.0.0.1;echo INYEC''TADO_42")
    assert r.status_code == 400 and "INYECTADO_42" not in r.get_data(as_text=True)


def test_path_traversal_factura(client):
    """CWE-22: ../ en /factura permite leer archivos del servidor."""
    login(client, "jperez", "123456")
    r = client.get("/factura?archivo=../../app.py")
    assert "Flask(__name__)" not in r.get_data(as_text=True), "Path Traversal en /factura"
    assert r.status_code == 400


def test_factura_ajena(client):
    """CWE-639: un cliente no puede ver la factura de otro."""
    login(client, "jperez", "123456")
    assert client.get("/factura?archivo=factura_1.txt").status_code == 403


def test_deserializacion_pickle(client):
    """CWE-502: pickle.loads ejecuta funciones arbitrarias (RCE)."""

    class Payload:
        def __reduce__(self):
            return (os.path.join, ("PICKLE", "RCE_OK"))

    datos = base64.b64encode(pickle.dumps(Payload())).decode()
    r = enviar_form(client, "/preferencias", {"datos": datos})
    assert "RCE_OK" not in r.get_data(as_text=True), "Deserialización insegura en /preferencias"
    assert r.status_code == 400


def test_ssrf_vista_previa(client, modulo, monkeypatch):
    """CWE-918: /vista-previa hace peticiones a cualquier URL interna."""
    llamadas = []

    class Falsa:
        status_code, text, headers = 200, "METADATA-INTERNA", {}

        def close(self):
            pass

    monkeypatch.setattr(modulo.requests, "get", lambda url, **kw: llamadas.append(url) or Falsa())
    client.get("/vista-previa?url=http://169.254.169.254/latest/meta-data/")
    client.get("/vista-previa?url=http://127.0.0.1:5000/api/pagos/config")
    assert llamadas == [], f"SSRF: la app hizo peticiones a {llamadas}"


def test_bypass_admin_por_parametro(client):
    """CWE-285: ?rol=admin da acceso al panel de administración."""
    r = client.get("/admin/usuarios?rol=admin")
    assert r.status_code == 403, "Control de acceso roto en /admin/usuarios"


def test_idor_perfil(client):
    """CWE-639: un cliente puede ver el perfil (RUT, tarjeta) de otro."""
    login(client, "jperez", "123456")
    assert client.get("/perfil/1").status_code == 403, "IDOR en /perfil"


def test_perfil_requiere_login(client):
    assert client.get("/perfil/2").status_code in (302, 401, 403)


def test_api_key_no_expuesta(client):
    """CWE-200: /api/pagos/config expone la API key sin autenticación."""
    r = client.get("/api/pagos/config")
    assert "sk_live" not in r.get_data(as_text=True) and r.status_code == 403


def test_tarjeta_no_almacenada_completa(client):
    """CWE-311/PCI: el número completo de tarjeta no debe mostrarse."""
    login(client, "jperez", "123456")
    assert "5500000000000004" not in client.get("/perfil/2").get_data(as_text=True)


def test_secret_key_no_hardcodeada(modulo):
    """CWE-798: SECRET_KEY fija en el código."""
    assert modulo.app.config["SECRET_KEY"] != "duoc-super-secreto-123"


def test_password_admin_no_hardcodeada(modulo):
    """CWE-798: contraseña de admin fija (admin123)."""
    assert modulo.ADMIN_PASS != "admin123"


def test_hash_no_md5(client, modulo):
    """CWE-916/328: contraseñas en MD5 sin salt."""
    import sqlite3

    conn = sqlite3.connect(modulo.DB_PATH)
    guardado = conn.execute("SELECT password FROM usuarios WHERE usuario='jperez'").fetchone()[0]
    conn.close()
    assert guardado != hashlib.md5(b"123456").hexdigest()


def test_debug_desactivado(modulo):
    """CWE-489/94: modo debug (consola Werkzeug = RCE)."""
    assert modulo.app.config["DEBUG"] is False


def test_cookie_sesion_httponly(client):
    """CWE-1004: cookies sin HttpOnly robables por XSS."""
    r = login(client, "jperez", "123456")
    cookies = r.headers.getlist("Set-Cookie")
    assert cookies and all("HttpOnly" in c for c in cookies), cookies


def test_csrf_requerido(client):
    """CWE-352: formularios sin token anti-CSRF."""
    assert client.post("/comentarios", data={"autor": "a", "texto": "b"}).status_code == 400


def test_cabeceras_seguridad(client):
    """CWE-693/1021: faltan CSP, X-Frame-Options, X-Content-Type-Options."""
    h = client.get("/").headers
    assert "Content-Security-Policy" in h and h.get("X-Frame-Options") == "DENY"
    assert h.get("X-Content-Type-Options") == "nosniff"


def test_fuerza_bruta_bloqueada(client):
    """CWE-307: login sin límite de intentos."""
    codigos = [login(client, "jperez", f"mala{i}").status_code for i in range(7)]
    assert 429 in codigos, f"Sin rate limiting en /login: {codigos}"


def test_logs_sin_contrasenas(client, caplog):
    """CWE-532: contraseñas escritas en los logs."""
    caplog.set_level(logging.DEBUG)
    login(client, "jperez", "ClaveSecretaQueNoDebeVerse")
    assert "ClaveSecretaQueNoDebeVerse" not in caplog.text
