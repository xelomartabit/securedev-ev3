# Imagen de la aplicacion SecureDev (EV3 OCY1102)
# Construir:  docker build --build-arg APP_VARIANT=secure -t securedev-app:secure .
#             docker build --build-arg APP_VARIANT=vulnerable -t securedev-app:vulnerable .
FROM python:3.15-slim

ARG APP_VARIANT=secure
ENV APP_VARIANT=${APP_VARIANT} \
    APP_VERSION=${APP_VARIANT} \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DB_PATH=/tmp/users.db

# ping es necesario para el endpoint /ping
RUN apt-get update && apt-get install -y --no-install-recommends iputils-ping \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Se copia solo la variante elegida
COPY app/ /srv/secure/
COPY vulnerable/ /srv/vulnerable/

# Buena practica: no ejecutar como root
RUN useradd --create-home --uid 10001 appuser
USER appuser

EXPOSE 5000
HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:5000/health')" || exit 1

CMD if [ "$APP_VARIANT" = "vulnerable" ]; then \
      cd /srv/vulnerable && exec gunicorn -b 0.0.0.0:5000 -w 1 app_vulnerable:app ; \
    else \
      cd /srv/secure && exec gunicorn -b 0.0.0.0:5000 -w 1 app:app ; \
    fi
