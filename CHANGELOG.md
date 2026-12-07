# CHANGELOG – SecureDev EV3

Formato: [Keep a Changelog](https://keepachangelog.com/es-ES/). Cada entrada se enlaza con su commit y build de Jenkins.

## [1.2.0] – Actualización de dependencias (Dependabot)
### Seguridad
- Flask 2.2.2 → 3.1.3, Werkzeug 2.2.2 → 3.1.9, Jinja2 3.1.2 → 3.1.6, MarkupSafe 2.1.1 → 3.0.4,
  gunicorn 20.1.0 → 27.0.1, prometheus-client 0.16.0 → 0.26.0 (PRs de Dependabot).
- pip-audit: de 37 vulnerabilidades conocidas a 0.

## [1.1.0] – Corrección de vulnerabilidades
### Seguridad
- CWE-89: consulta SQL parametrizada y validación de `username`.
- CWE-78: se elimina `os.system`; lista blanca y `subprocess` sin shell.
- CWE-502: se reemplaza `pickle` por `json` con validación de esquema.
- CWE-79: escapado de salida y cabeceras de seguridad (CSP, X-Frame-Options, nosniff).
### Añadido
- Métricas Prometheus (`http_requests_total`, `security_events_total`) y logs JSON.
- Pruebas de seguridad con pytest (18 casos).

## [1.0.0] – Línea base
### Añadido
- Código vulnerable entregado por el docente y app web vulnerable para DAST.
- Jenkinsfile con etapas Build, Test, SAST, SCA, Deploy, DAST, Monitor y Documentación.
- Configuración de Dependabot, Prometheus y Grafana.
