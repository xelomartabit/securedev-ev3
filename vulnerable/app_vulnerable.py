"""
App web VULNERABLE (version "antes") para la EV3 - OCY1102.

Reune en una sola aplicacion Flask la MISMA logica insegura de los 4 scripts
entregados por el docente, para que OWASP ZAP (DAST) pueda atacarla via HTTP:

  /xss?input=...        -> vulnerable_xss_flask.py          (CWE-79)
  /user?username=...    -> vulnerable_sql_injection.py      (CWE-89)
  /ping?host=...        -> vulnerable_injection_command.py  (CWE-78)
  /load  (POST archivo) -> vulnerable_deserialization.py    (CWE-502)

NO USAR EN PRODUCCION. Solo para laboratorio.
"""
import os
import pickle
import sqlite3
import time

from flask import Flask, Response, request
from prometheus_client import CONTENT_TYPE_LATEST, Counter, generate_latest

app = Flask(__name__)
DB_PATH = os.environ.get("DB_PATH", "users.db")

HTTP_REQUESTS = Counter(
    "http_requests_total", "Total de peticiones HTTP", ["method", "endpoint", "status"]
)


def init_db():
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


@app.after_request
def count_request(resp):
    HTTP_REQUESTS.labels(request.method, request.path, resp.status_code).inc()
    return resp


@app.route("/")
def home():
    return """
    <h1>SecureDev - App vulnerable (EV3)</h1>
    <ul>
      <li><a href="/xss?input=hola">XSS</a></li>
      <li><a href="/user?username=admin">SQL Injection</a></li>
      <li><a href="/ping?host=127.0.0.1">Command Injection</a></li>
    </ul>
    <form action="/load" method="post" enctype="multipart/form-data">
      <input type="file" name="file"><input type="submit" value="Cargar datos">
    </form>
    """


@app.route("/xss")
def xss():
    # VULNERABILIDAD: entrada del usuario insertada en HTML sin escapado
    user_input = request.args.get("input", "")
    return f"<h1>{user_input}</h1>"


@app.route("/user")
def user():
    # VULNERABILIDAD: concatenacion directa en la consulta SQL
    username = request.args.get("username", "")
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    query = f"SELECT * FROM users WHERE username = '{username}'"
    try:
        cursor.execute(query)
        result = cursor.fetchall()
    except sqlite3.Error as e:
        # Ademas filtra el error de la BD al usuario (fuga de informacion)
        return f"<pre>Error SQL: {e}\nQuery: {query}</pre>", 500
    finally:
        conn.close()
    return f"<pre>{result}</pre>"


@app.route("/ping")
def ping():
    # VULNERABILIDAD: la entrada del usuario va directo a la shell del sistema
    host = request.args.get("host", "")
    output = os.popen(f"ping -c 1 {host}").read()
    return f"<pre>{output}</pre>"


@app.route("/load", methods=["POST"])
def load():
    # VULNERABILIDAD: deserializacion pickle de datos no confiables (RCE)
    f = request.files.get("file")
    if not f:
        return "Falta archivo", 400
    data = pickle.loads(f.read())
    return f"<pre>{data}</pre>"


@app.route("/metrics")
def metrics():
    return Response(generate_latest(), mimetype=CONTENT_TYPE_LATEST)


@app.route("/health")
def health():
    return {"status": "ok", "version": "vulnerable", "ts": time.time()}


init_db()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
