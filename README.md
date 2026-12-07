# SecureDev – Pipeline DevSecOps (EV3 ciberseguridad)

Pipeline CI/CD en **Jenkins + Docker** con revisiones de seguridad continuas:

| Etapa Jenkins | Herramienta | Qué detecta / hace |
|---|---|---|
| Build | pip + Docker | Instala dependencias y construye la imagen `securedev-app` |
| Test | pytest | Pruebas unitarias que verifican que cada corrección bloquea el ataque |
| SAST | Bandit | Código inseguro: `os.system`, `pickle`, SQL concatenado, `debug=True` |
| SCA | pip-audit + **Dependabot** | CVEs en dependencias; Dependabot abre PRs con versiones seguras |
| Deploy | Docker | Despliega el contenedor `ev3-app` en la red `ev3net` (puerto 5000) |
| DAST | **OWASP ZAP** | Ataca la app en ejecución: XSS, SQLi, Command Injection, cabeceras |
| Monitor | Prometheus + **Grafana** | Métricas `/metrics`, alertas de ataques, dashboard en tiempo real |
| Documentación | Doxygen + build_info.json | Documentación del código y registro de trazabilidad de cada build |

## Estructura

```
vulnerable/   código entregado por el docente (ANTES) + app_vulnerable.py (versión web para ZAP)
app/          código corregido (DESPUÉS) + app.py (Flask segura e instrumentada)
tests/        pruebas de seguridad (pytest)
scripts/      zap_summary.py (resumen ZAP) y attack_sim.py (simulación de incidentes)
monitoring/   docker-compose de Prometheus + Grafana, reglas de alerta y dashboard
jenkins/      Dockerfile de Jenkins con python3, docker CLI y doxygen
.github/      dependabot.yml
docs/         Doxyfile y referencia de dependencias actualizadas
```

## Vulnerabilidades corregidas

| Archivo original | CWE | Corrección |
|---|---|---|
| vulnerable_sql_injection.py | CWE-89 | Consulta parametrizada + validación por lista blanca |
| vulnerable_injection_command.py | CWE-78 | Lista blanca + `subprocess.run([...], shell=False)` |
| vulnerable_deserialization.py | CWE-502 | `pickle` → `json`, límite de tamaño, control de ruta |
| vulnerable_xss_flask.py | CWE-79 | `markupsafe.escape` + cabeceras CSP / nosniff / X-Frame-Options |

## Uso rápido

```bash
docker network create ev3net
cd monitoring && cp .env.example .env && docker compose up -d   # Prometheus :9090, Grafana :3000
# En Jenkins: job Pipeline from SCM -> Build with Parameters (APP_VARIANT=vulnerable | secure)
python scripts/attack_sim.py http://127.0.0.1:5000                 # simular incidente
```
