"""Pruebas de seguridad unitarias: verifican que cada correccion bloquea el ataque."""
import io
import os
import pickle
import re
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))
os.environ.setdefault("DB_PATH", os.path.join(os.path.dirname(__file__), "test_users.db"))

import app as webapp  # noqa: E402
from secure_deserialization import parse_data  # noqa: E402
from secure_injection_command import is_valid_host, run_command  # noqa: E402
from secure_sql_injection import get_user_info, is_valid_username  # noqa: E402


@pytest.fixture
def client():
    webapp.app.config["TESTING"] = True
    with webapp.app.test_client() as c:
        yield c


# ---------- SQL Injection (CWE-89)
@pytest.mark.parametrize("payload", ["' OR '1'='1", "admin'--", "x'; DROP TABLE users;--", "a b"])
def test_sqli_payloads_rechazados(payload):
    assert not is_valid_username(payload)
    with pytest.raises(ValueError):
        get_user_info(payload, os.environ["DB_PATH"])


def test_sqli_usuario_valido(client):
    r = client.get("/user?username=admin")
    assert r.status_code == 200 and b"admin@securedev.cl" in r.data
    assert b"Admin123!" not in r.data  # no se expone la password


def test_sqli_endpoint_no_devuelve_todos(client):
    r = client.get("/user?username=' OR '1'='1")
    assert r.status_code == 400 and b"pedro" not in r.data


# ---------- Command Injection (CWE-78)
@pytest.mark.parametrize("payload", ["127.0.0.1; cat /etc/passwd", "8.8.8.8 && whoami", "$(id)", "`id`", "a|b"])
def test_cmdi_hosts_rechazados(payload, client):
    assert not is_valid_host(payload)
    assert client.get("/ping", query_string={"host": payload}).status_code == 400


def test_cmdi_accion_fuera_de_lista_blanca():
    with pytest.raises(ValueError):
        run_command("rm -rf /")


# ---------- XSS (CWE-79)
def test_xss_escapado(client):
    r = client.get("/xss", query_string={"input": "<script>alert(1)</script>"})
    assert b"<script>" not in r.data and b"&lt;script&gt;" in r.data


def test_cabeceras_seguridad(client):
    r = client.get("/")
    assert "Content-Security-Policy" in r.headers
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert r.headers["X-Frame-Options"] == "DENY"


# ---------- Deserializacion insegura (CWE-502)
class Exploit:
    def __reduce__(self):
        return (os.system, ("echo PWNED",))


def test_pickle_malicioso_rechazado(client):
    evil = pickle.dumps(Exploit())
    with pytest.raises(ValueError):
        parse_data(evil)
    token = re.search(r'name="csrf_token" value="([^"]+)"', client.get("/").data.decode()).group(1)
    r = client.post("/load", data={"csrf_token": token, "file": (io.BytesIO(evil), "evil.pkl")},
                    content_type="multipart/form-data")
    assert r.status_code == 400


def test_load_sin_token_csrf_rechazado(client):
    r = client.post("/load", data={"file": (io.BytesIO(b'{"a": 1}'), "d.json")},
                    content_type="multipart/form-data")
    assert r.status_code == 403


def test_json_valido_aceptado():
    assert parse_data(b'{"nombre": "Ana", "edad": 30}') == {"nombre": "Ana", "edad": 30}


# ---------- Monitorizacion
def test_metricas_eventos_seguridad(client):
    client.get("/xss", query_string={"input": "<script>x</script>"})
    m = client.get("/metrics").data.decode()
    assert 'security_events_total{type="xss"}' in m
