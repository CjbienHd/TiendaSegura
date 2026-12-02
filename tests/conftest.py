import os
import sys

import pytest

# Valores de prueba (solo para los tests; en el pipeline vienen de credenciales Jenkins)
os.environ.setdefault("ADMIN_PASSWORD", "Admin-Test-2026!")
os.environ.setdefault("SECRET_KEY", "clave-solo-para-tests-0123456789abcdef")
os.environ.setdefault("API_KEY_PAGOS", "sk_test_clave_de_prueba_1234567890")

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import app as tienda  # noqa: E402


@pytest.fixture()
def modulo():
    return tienda


@pytest.fixture()
def client():
    tienda.app.config["TESTING"] = True
    tienda.init_db()
    # Reinicia el contador anti fuerza bruta entre tests (si existe)
    if hasattr(tienda, "_intentos_fallidos"):
        tienda._intentos_fallidos.clear()
    with tienda.app.test_client() as c:
        yield c
