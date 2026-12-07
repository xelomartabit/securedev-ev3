# Jenkins con las herramientas que necesita el pipeline DevSecOps:
#  - python3 + venv (pruebas, Bandit, pip-audit)
#  - docker CLI (build de la imagen, deploy y OWASP ZAP en contenedor)
#  - doxygen (documentacion automatica)
FROM jenkins/jenkins:lts-jdk21
USER root
RUN apt-get update && apt-get install -y --no-install-recommends \
        python3 python3-venv python3-pip doxygen curl \
    && rm -rf /var/lib/apt/lists/*
# Solo el cliente de Docker (el daemon es el de Docker Desktop via docker.sock)
COPY --from=docker:cli /usr/local/bin/docker /usr/local/bin/docker
USER jenkins
