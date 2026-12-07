"""!
@file app.py
@brief App web SEGURA (version "despues") de SecureDev - EV3 OCY1102.

Expone los mismos endpoints que vulnerable/app_vulnerable.py pero usando los
modulos corregidos. Ademas instrumenta la app para monitorizacion:
 - /metrics : metricas Prometheus (peticiones, latencia, eventos de seguridad).
 - Logs en formato JSON (stdout) con cada intento de ataque bloqueado.
"""
import json
import logging
import os
import hmac
import re
import secrets
import sqlite3
import sys
import time

from flask import Flask, Response, g, request, session
from markupsafe import escape
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Histogram, generate_latest

from secure_deserialization import parse_data
from secure_injection_command import ping_host
from secure_sql_injection import get_user_info

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024  # 1 MB
# Clave de sesion desde variable de entorno (nunca escrita en el codigo)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Strict"
DB_PATH = os.environ.get("DB_PATH", "users.db")
APP_VERSION = os.environ.get("APP_VERSION", "secure")

# ---------------------------------------------------------------- metricas
HTTP_REQUESTS = Counter(
    "http_requests_total", "Total de peticiones HTTP", ["method", "endpoint", "status"]
)
REQUEST_LATENCY = Histogram(
    "http_request_duration_seconds", "Latencia de peticiones HTTP", ["endpoint"]
)
SECURITY_EVENTS = Counter(
    "security_events_total", "Intentos de ataque detectados y bloqueados", ["type"]
)

## Patrones tipicos de payloads XSS (solo para deteccion/alerta; la defensa es el escapado).
XSS_PATTERN = re.compile(r"(<\s*script|on\w+\s*=|javascript:|<\s*img|<\s*svg)", re.I)

# ---------------------------------------------------------------- logging JSON
logger = logging.getLogger("securedev")
_handler = logging.StreamHandler(sys.stdout)
_handler.setFormatter(logging.Formatter("%(message)s"))
logger.addHandler(_handler)
logger.setLevel(logging.INFO)


def log_event(level, event, **fields):
    """!
    @brief Escribe un log estructurado en JSON (facil de indexar en Kibana/Loki).
    """
    record = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "level": level, "event": event,
              "ip": request.remote_addr if request else None, **fields}
    logger.log(getattr(logging, level), json.dumps(record))


def security_event(kind, payload):
    """!
    @brief Registra un intento de ataque bloqueado (metrica + log).
    @param kind Tipo de ataque (sqli, cmdi, xss, deserialization).
    @param payload Entrada recibida (se trunca).
    """
    SECURITY_EVENTS.labels(kind).inc()
    log_event("WARNING", "attack_blocked", type=kind, path=request.path, payload=str(payload)[:100])


def init_db():
    """!
    @brief Crea la BD de ejemplo con usuarios de prueba.
    """
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        "CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, email TEXT)"
    )
    if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        conn.executemany(
            "INSERT INTO users (username, password, email) VALUES (?, ?, ?)",
            [
                ("admin", "Admin123!", "admin@securedev.cl"),
                ("pedro", "pedro2024", "pedro@securedev.cl"),
                ("maria", "maria2024", "maria@securedev.cl"),
            ],
        )
    conn.commit()
    conn.close()


# ---------------------------------------------------------------- hooks
@app.before_request
def start_timer():
    g.start = time.time()


@app.after_request
def after(resp):
    """!
    @brief Cabeceras de seguridad + metricas por peticion.
    """
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'none'; object-src 'none'; frame-ancestors 'none'; form-action 'self'"
    )
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    resp.headers["Cross-Origin-Embedder-Policy"] = "require-corp"
    endpoint = request.url_rule.rule if request.url_rule else "unknown"
    HTTP_REQUESTS.labels(request.method, endpoint, resp.status_code).inc()
    REQUEST_LATENCY.labels(endpoint).observe(time.time() - g.get("start", time.time()))
    if resp.status_code >= 400:
        log_event("ERROR" if resp.status_code >= 500 else "INFO", "http_error",
                  path=request.path, status=resp.status_code)
    return resp


# ---------------------------------------------------------------- rutas
def csrf_token():
    """!
    @brief Genera (una vez por sesion) el token anti-CSRF del formulario.
    """
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return session["csrf_token"]


@app.route("/")
def home():
    return f"""<!DOCTYPE html><html lang="es"><head><title>SecureDev</title></head><body>
    <h1>SecureDev - App segura (EV3)</h1>
    <ul>
      <li><a href="/xss?input=hola">XSS (corregido)</a></li>
      <li><a href="/user?username=admin">SQL Injection (corregido)</a></li>
      <li><a href="/ping?host=127.0.0.1">Command Injection (corregido)</a></li>
    </ul>
    <form action="/load" method="post" enctype="multipart/form-data">
      <input type="hidden" name="csrf_token" value="{csrf_token()}">
      <input type="file" name="file"><input type="submit" value="Cargar datos (JSON)">
    </form></body></html>"""


@app.route("/xss")
def xss():
    user_input = request.args.get("input", "")[:200]
    if XSS_PATTERN.search(user_input):
        security_event("xss", user_input)
    return f"<h1>{escape(user_input)}</h1>"


@app.route("/user")
def user():
    username = request.args.get("username", "")
    try:
        rows = get_user_info(username, DB_PATH)
    except ValueError:
        security_event("sqli", username)
        return "<p>Nombre de usuario invalido</p>", 400
    except sqlite3.Error:
        return "<p>Error interno</p>", 500
    items = "".join(f"<li>{escape(r[1])} - {escape(r[2])}</li>" for r in rows)
    return f"<ul>{items}</ul>" if rows else "<p>Usuario no encontrado</p>"


@app.route("/ping")
def ping():
    host = request.args.get("host", "")
    try:
        output = ping_host(host)
    except ValueError:
        security_event("cmdi", host)
        return "<p>Host invalido</p>", 400
    except Exception:  # timeout / ping no disponible
        return "<p>No se pudo ejecutar ping</p>", 503
    return f"<pre>{escape(output)}</pre>"


@app.route("/load", methods=["POST"])
def load():
    sent = request.form.get("csrf_token", "")
    if not hmac.compare_digest(sent, session.get("csrf_token", "")) or not sent:
        security_event("csrf", request.referrer)
        return "<p>Token CSRF invalido</p>", 403
    f = request.files.get("file")
    if not f:
        return "<p>Falta archivo</p>", 400
    try:
        data = parse_data(f.read())
    except ValueError:
        security_event("deserialization", f.filename)
        return "<p>Archivo rechazado: solo se acepta JSON valido</p>", 400
    return f"<pre>{escape(json.dumps(data, ensure_ascii=False))}</pre>"


@app.route("/metrics")
def metrics():
    return Response(generate_latest(), mimetype=CONTENT_TYPE_LATEST)


@app.route("/health")
def health():
    return {"status": "ok", "version": APP_VERSION}


@app.route("/robots.txt")
def robots():
    return Response("User-agent: *\nDisallow:\n", mimetype="text/plain")


init_db()

if __name__ == "__main__":
    # dentro de contenedor
    app.run(host="0.0.0.0", port=5000, debug=False)  # nosec B104
