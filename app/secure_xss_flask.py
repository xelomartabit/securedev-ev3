"""!
@file secure_xss_flask.py
@brief Version corregida de vulnerable_xss_flask.py (CWE-79 Cross-Site Scripting reflejado).

Mitigaciones aplicadas:
 - Escapado de salida con markupsafe.escape (< > " ' & se convierten en entidades HTML).
 - Cabeceras de seguridad: Content-Security-Policy, X-Content-Type-Options, X-Frame-Options.
 - Modo debug desactivado.
"""
from flask import Flask, request
from markupsafe import escape

app = Flask(__name__)


@app.after_request
def security_headers(resp):
    """!
    @brief Agrega cabeceras HTTP de seguridad a cada respuesta.
    """
    resp.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'none'; frame-ancestors 'none'"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    return resp


@app.route("/")
def index():
    """!
    @brief Muestra el texto recibido, escapado.
    """
    user_input = request.args.get("input", "")[:200]
    return f"<h1>{escape(user_input)}</h1>"


if __name__ == "__main__":
    app.run(debug=False)
