// =============================================================================
//  Pipeline DevSecOps - SecureDev - EV3 OCY1102
//  Etapas: Checkout -> Build -> Test -> SAST (Bandit) -> SCA (pip-audit/Dependabot)
//          -> Deploy (Docker) -> DAST (OWASP ZAP) -> Monitor -> Documentacion
// =============================================================================
pipeline {
    agent any

    parameters {
        // Por defecto 'secure' (estado de produccion: lo usan los builds automaticos de pollSCM/Dependabot)
        choice(name: 'APP_VARIANT', choices: ['secure', 'vulnerable'],
               description: 'secure = codigo corregido (DESPUES) | vulnerable = codigo entregado por el docente (ANTES)')
        choice(name: 'ZAP_SCAN', choices: ['full', 'baseline'],
               description: 'full = escaneo activo (detecta XSS/SQLi/CMDi) | baseline = solo pasivo (rapido)')
    }

    // Trazabilidad: revisa el repo cada 5 min -> cada merge de Dependabot dispara el pipeline
    triggers { pollSCM('H/5 * * * *') }

    options {
        timestamps()
        buildDiscarder(logRotator(numToKeepStr: '20'))
        timeout(time: 45, unit: 'MINUTES')
    }

    environment {
        IMAGE     = "securedev-app"
        TAG       = "${params.APP_VARIANT}-${env.BUILD_NUMBER}"
        NET       = "ev3net"
        APP_NAME  = "ev3-app"
        APP_URL   = "http://ev3-app:5000"
        SRC_DIR   = "${params.APP_VARIANT == 'secure' ? 'app' : 'vulnerable'}"
        ZAP_IMAGE = "ghcr.io/zaproxy/zaproxy:stable"
    }

    stages {

        stage('Checkout') {
            steps {
                checkout scm
                sh '''
                  mkdir -p reports
                  echo "Commit: $(git rev-parse --short HEAD) - $(git log -1 --pretty='%an: %s')"
                '''
            }
        }

        stage('Build') {
            steps {
                echo "Construyendo variante: ${params.APP_VARIANT}"
                sh '''
                  python3 -m venv .venv
                  . .venv/bin/activate
                  pip install -q --upgrade pip
                  pip install -q -r requirements.txt -r requirements-dev.txt
                  docker build --build-arg APP_VARIANT=${APP_VARIANT} -t ${IMAGE}:${TAG} -t ${IMAGE}:${APP_VARIANT} .
                '''
            }
        }

        stage('Test') {
            steps {
                // Pruebas unitarias de seguridad (validan que las correcciones bloquean los ataques)
                sh '''
                  . .venv/bin/activate
                  python -m pytest tests -v --junitxml=reports/pytest.xml
                '''
            }
            post { always { junit allowEmptyResults: true, testResults: 'reports/pytest.xml' } }
        }

        stage('SAST - Bandit') {
            steps {
                sh '''
                  . .venv/bin/activate
                  bandit -r ${SRC_DIR} -f html -o reports/bandit.html --exit-zero
                  bandit -r ${SRC_DIR} -f json -o reports/bandit.json --exit-zero
                  bandit -r ${SRC_DIR} -f txt  -o reports/bandit.txt  --exit-zero
                  cat reports/bandit.txt
                '''
                script {
                    // Severidad media o alta -> build UNSTABLE (amarillo)
                    def rc = sh(returnStatus: true, script: '. .venv/bin/activate && bandit -r ${SRC_DIR} -ll -q')
                    if (rc != 0) { unstable('Bandit encontro vulnerabilidades de severidad media/alta') }
                }
            }
        }

        stage('SCA - Dependencias') {
            steps {
                // pip-audit consulta la base OSV/PyPI de CVEs. Dependabot (GitHub) abre los PR de actualizacion.
                sh '''
                  . .venv/bin/activate
                  pip-audit -r requirements.txt -f markdown -o reports/pip-audit.md || true
                  pip-audit -r requirements.txt -f json -o reports/pip-audit.json || true
                  cat reports/pip-audit.md
                '''
                script {
                    def rc = sh(returnStatus: true, script: '. .venv/bin/activate && pip-audit -r requirements.txt --progress-spinner off')
                    if (rc != 0) { unstable('Dependencias con CVEs conocidos: revisar PRs de Dependabot') }
                }
            }
        }

        stage('Deploy (entorno de pruebas)') {
            steps {
                sh '''
                  docker network create ${NET} 2>/dev/null || true
                  docker rm -f ${APP_NAME} 2>/dev/null || true
                  docker run -d --name ${APP_NAME} --network ${NET} -p 5000:5000 \
                         --label ev3.build=${BUILD_NUMBER} ${IMAGE}:${TAG}
                  # Esperar a que la app responda
                  for i in $(seq 1 30); do
                    docker exec ${APP_NAME} python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:5000/health')" && break
                    sleep 2
                  done
                  docker ps --filter name=${APP_NAME}
                '''
            }
        }

        stage('DAST - OWASP ZAP') {
            steps {
                script {
                    def zapScript = params.ZAP_SCAN == 'full' ? 'zap-full-scan.py -m 2 -T 20' : 'zap-baseline.py -m 2'
                    sh """
                      docker rm -f zap-ev3 2>/dev/null || true
                      docker run --name zap-ev3 --network ${env.NET} -u root ${env.ZAP_IMAGE} bash -c \
                        "mkdir -p /zap/wrk && ${zapScript} -t ${env.APP_URL} -r zap_report.html -J zap_report.json -w zap_report.md -I" || true
                      docker cp zap-ev3:/zap/wrk/zap_report.html reports/ || true
                      docker cp zap-ev3:/zap/wrk/zap_report.json reports/ || true
                      docker cp zap-ev3:/zap/wrk/zap_report.md   reports/ || true
                      docker rm -f zap-ev3 || true
                    """
                    sh 'python3 scripts/zap_summary.py reports/zap_report.json reports/zap_summary.md'
                    def high = readFile('reports/zap_high_count.txt').trim()
                    if (high != '0') { unstable("OWASP ZAP encontro ${high} alerta(s) de riesgo ALTO") }
                }
            }
        }

        stage('Monitor') {
            steps {
                // Verifica que la app expone metricas y que Prometheus la esta recolectando
                sh '''
                  docker exec ${APP_NAME} python -c "import urllib.request;print(urllib.request.urlopen('http://127.0.0.1:5000/metrics').read().decode()[:600])"
                  docker exec prometheus wget -qO- "http://localhost:9090/api/v1/query?query=up" \
                     > reports/prometheus_up.json 2>/dev/null \
                     && cat reports/prometheus_up.json || echo "Prometheus no esta levantado (ver monitoring/docker-compose.yml)"
                '''
            }
        }

        stage('Documentacion y trazabilidad') {
            environment { RESULTADO = "${currentBuild.currentResult}" }
            steps {
                sh '''
                  # Documentacion tecnica automatica desde los comentarios del codigo
                  doxygen docs/Doxyfile > reports/doxygen.log 2>&1 || echo "doxygen no disponible"
                  # Registro de trazabilidad del build
                  cat > reports/build_info.json <<EOF
{
  "build": "${BUILD_NUMBER}",
  "job": "${JOB_NAME}",
  "fecha": "$(date -Iseconds)",
  "variante": "${APP_VARIANT}",
  "commit": "$(git rev-parse HEAD)",
  "autor_commit": "$(git log -1 --pretty=%an)",
  "mensaje_commit": "$(git log -1 --pretty=%s | tr '"' ' ')",
  "imagen": "${IMAGE}:${TAG}",
  "image_id": "$(docker image inspect ${IMAGE}:${TAG} --format '{{.Id}}')",
  "zap_scan": "${ZAP_SCAN}",
  "resultado_parcial": "${RESULTADO}"
}
EOF
                  cat reports/build_info.json
                  git log --oneline -15 > reports/git_history.txt
                '''
            }
        }
    }

    post {
        always {
            archiveArtifacts artifacts: 'reports/**, docs/html/**', allowEmptyArchive: true, fingerprint: true
            echo "Resultado: ${currentBuild.currentResult} | Reportes archivados en 'Build Artifacts'"
        }
        unstable { echo 'Pipeline UNSTABLE: se detectaron vulnerabilidades. Revisar reports/.' }
        success  { echo 'Pipeline OK: sin vulnerabilidades altas.' }
    }
}
