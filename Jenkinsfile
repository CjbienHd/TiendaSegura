// =============================================================================
// Pipeline CI/CD DevSecOps - TiendaSegura (OCY1102 - Evaluación Parcial 3)
//
// Etapas: Checkout y trazabilidad -> Build -> Revisiones de seguridad (SAST
// Bandit + SCA pip-audit) -> Pruebas -> Deploy -> DAST OWASP ZAP -> Monitor.
// Cada build deja en "reports/" sus reportes y un resumen de trazabilidad.
//
// Gestión de dependencias: Dependabot (GitHub) abre PRs/ramas con versiones
// nuevas; este pipeline (Multibranch) las construye y verifica automáticamente.
// =============================================================================

// Quality gate: en modo auditoría registra y marca UNSTABLE, si no detiene el pipeline.
def gate(String mensaje) {
    if (params.MODO_AUDITORIA) {
        unstable("[AUDITORÍA] ${mensaje}")
    } else {
        error("[QUALITY GATE] ${mensaje}")
    }
}

def contar(String herramienta) {
    return sh(script: "python3 ci/seguridad.py contar ${herramienta}", returnStdout: true).trim().toInteger()
}

pipeline {
    agent any

    options {
        timestamps()
        disableConcurrentBuilds()
        buildDiscarder(logRotator(numToKeepStr: '30', artifactNumToKeepStr: '30'))
        timeout(time: 75, unit: 'MINUTES')
    }

    parameters {
        choice(name: 'ZAP_SCAN', choices: ['full', 'baseline'],
               description: 'full = escaneo activo (detecta SQLi, XSS, etc., ~10-20 min). baseline = escaneo pasivo (~2 min).')
        booleanParam(name: 'MODO_AUDITORIA', defaultValue: false,
               description: 'Marcado: registra los hallazgos y marca UNSTABLE sin detener el pipeline (análisis inicial del código vulnerable). Sin marcar: quality gate estricto.')
    }

    environment {
        IMAGE   = 'tiendasegura'
        RED     = 'devsecops'
        REPORTS = 'reports'
    }

    stages {

        stage('Checkout y trazabilidad') {
            steps {
                checkout scm
                script {
                    env.GIT_SHORT    = sh(script: 'git rev-parse --short HEAD', returnStdout: true).trim()
                    env.COMMIT_AUTOR = sh(script: "git log -1 --pretty=format:'%an <%ae>'", returnStdout: true).trim()
                    env.COMMIT_MSG   = sh(script: "git log -1 --pretty=format:'%s'", returnStdout: true).trim()
                    env.RAMA         = env.BRANCH_NAME ?: 'main'
                    env.ES_MAIN      = (env.RAMA in ['main', 'master']) ? 'true' : 'false'
                    def ramaSegura   = env.RAMA.replaceAll('[^a-zA-Z0-9]', '-').toLowerCase()
                    ramaSegura       = ramaSegura.length() > 40 ? ramaSegura.substring(0, 40) : ramaSegura
                    env.IMAGE_TAG    = "${env.IMAGE}:${ramaSegura}-${env.BUILD_NUMBER}"
                    env.APP_CONTAINER = (env.ES_MAIN == 'true') ? 'tiendasegura' : "tiendasegura-${ramaSegura}"
                    env.ZAP_CONTAINER = "zap-${ramaSegura}-${env.BUILD_NUMBER}"
                    env.ZAP_SCAN       = params.ZAP_SCAN ?: 'full'
                    env.MODO_AUDITORIA = "${params.MODO_AUDITORIA ?: false}"
                    currentBuild.description = "${env.RAMA} @ ${env.GIT_SHORT} | ZAP=${env.ZAP_SCAN} | auditoría=${env.MODO_AUDITORIA}"
                }
                sh '''
                    rm -rf reports && mkdir -p reports
                    git log -10 --pretty=format:"%h | %ad | %an | %s" --date=iso > reports/git-historial.txt
                    echo "Commit: ${GIT_SHORT} | Autor: ${COMMIT_AUTOR} | Rama: ${RAMA}"
                '''
            }
        }

        stage('Build') {
            steps {
                sh '''
                    python3 -m venv .venv
                    . .venv/bin/activate
                    pip install -q --upgrade pip
                    pip install -q -r requirements.txt -r requirements-dev.txt
                    pip freeze > reports/dependencias-instaladas.txt
                    pip list --outdated > reports/dependencias-desactualizadas.txt || true
                    python -m py_compile app.py

                    docker build --pull \
                      --label git.commit=${GIT_SHORT} \
                      --label jenkins.build=${BUILD_NUMBER} \
                      -t ${IMAGE_TAG} .
                    docker image inspect ${IMAGE_TAG} --format '{{.Id}}' > reports/imagen-id.txt
                '''
            }
        }

        stage('Revisiones de seguridad') {
            parallel {
                stage('SAST - Bandit') {
                    steps {
                        sh '''
                            python3 -m venv .venv-ci
                            . .venv-ci/bin/activate
                            pip install -q -r requirements-ci.txt
                            touch .venv-ci/.listo
                            bandit app.py -f json -o reports/bandit.json || true
                            bandit app.py -f html -o reports/bandit.html || true
                            bandit app.py -f txt  -o reports/bandit.txt  || true
                            cat reports/bandit.txt
                        '''
                        script {
                            def n = contar('bandit')
                            echo "Bandit: ${n} hallazgos de severidad alta/media"
                            if (n > 0) { gate("Bandit encontró ${n} hallazgos de severidad alta/media en app.py") }
                        }
                    }
                }
                stage('SCA - pip-audit (dependencias)') {
                    steps {
                        sh '''
                            # Espera a que exista el entorno de herramientas (lo crea la etapa paralela)
                            for i in $(seq 1 60); do [ -f .venv-ci/.listo ] && break; sleep 5; done
                            . .venv-ci/bin/activate
                            OPC="-r requirements.txt --no-deps --disable-pip --desc"
                            pip-audit $OPC -f json -o reports/pip-audit.json || true
                            pip-audit $OPC -f markdown -o reports/pip-audit.md || true
                            pip-audit $OPC -f cyclonedx-json -o reports/sbom-cyclonedx.json || true
                            cat reports/pip-audit.md || true
                        '''
                        script {
                            def n = contar('pipaudit')
                            echo "pip-audit: ${n} vulnerabilidades conocidas en dependencias"
                            if (n > 0) { gate("pip-audit encontró ${n} vulnerabilidades en requirements.txt (actualizar vía Dependabot)") }
                        }
                    }
                }
            }
        }

        stage('Pruebas (unitarias y de seguridad)') {
            steps {
                script {
                    def rc = sh(script: '''
                        . .venv/bin/activate
                        pytest tests -v --junitxml=reports/junit.xml > reports/pytest.txt 2>&1
                    ''', returnStatus: true)
                    sh 'cat reports/pytest.txt'
                    junit allowEmptyResults: true, testResults: 'reports/junit.xml'
                    if (rc != 0) {
                        gate("Pruebas fallidas: ${contar('pytest')} (ver reports/pytest.txt)")
                    }
                }
            }
        }

        stage('Deploy') {
            steps {
                withCredentials([
                    string(credentialsId: 'tiendasegura-secret-key',     variable: 'APP_SECRET_KEY'),
                    string(credentialsId: 'tiendasegura-admin-password', variable: 'APP_ADMIN_PASSWORD'),
                    string(credentialsId: 'tiendasegura-api-key-pagos',  variable: 'APP_API_KEY')
                ]) {
                    sh '''
                        docker rm -f ${APP_CONTAINER} >/dev/null 2>&1 || true
                        PUERTO=""
                        if [ "$ES_MAIN" = "true" ]; then PUERTO="-p 5000:5000"; fi

                        # Secretos vía archivo temporal (no quedan en la línea de comandos ni en el log)
                        umask 077
                        printf 'SECRET_KEY=%s\\nADMIN_PASSWORD=%s\\nAPI_KEY_PAGOS=%s\\n' \
                          "$APP_SECRET_KEY" "$APP_ADMIN_PASSWORD" "$APP_API_KEY" > .app.env

                        docker run -d --name ${APP_CONTAINER} --network ${RED} $PUERTO \
                          --restart unless-stopped --env-file .app.env \
                          --label git.commit=${GIT_SHORT} --label jenkins.build=${BUILD_NUMBER} \
                          ${IMAGE_TAG}
                        rm -f .app.env

                        for i in $(seq 1 30); do
                          if curl -fsS http://${APP_CONTAINER}:5000/health; then
                            echo "  -> ${APP_CONTAINER} desplegado (imagen ${IMAGE_TAG})"
                            exit 0
                          fi
                          sleep 2
                        done
                        docker logs --tail 50 ${APP_CONTAINER}
                        exit 1
                    '''
                }
            }
        }

        stage('DAST - OWASP ZAP') {
            steps {
                script {
                    def zapScript = (env.ZAP_SCAN == 'full') ? 'zap-full-scan.py' : 'zap-baseline.py'
                    def extra = (env.ZAP_SCAN == 'full')
                        ? "-m 3 -z '-config scanner.maxScanDurationInMins=20 -config scanner.maxRuleDurationInMins=3'"
                        : '-m 2'
                    sh """
                        docker rm -f ${env.ZAP_CONTAINER} >/dev/null 2>&1 || true
                        docker pull -q zaproxy/zap-stable
                        docker run --name ${env.ZAP_CONTAINER} --network ${env.RED} -u zap zaproxy/zap-stable \
                          bash -c "mkdir -p /zap/wrk && ${zapScript} -t http://${env.APP_CONTAINER}:5000 \
                            -r zap_report.html -J zap_report.json -w zap_report.md -I ${extra}" \
                          || echo "ZAP terminó con código \$?"
                        docker cp ${env.ZAP_CONTAINER}:/zap/wrk/zap_report.html reports/ || true
                        docker cp ${env.ZAP_CONTAINER}:/zap/wrk/zap_report.json reports/ || true
                        docker cp ${env.ZAP_CONTAINER}:/zap/wrk/zap_report.md   reports/ || true
                        docker rm -f ${env.ZAP_CONTAINER} >/dev/null 2>&1 || true
                    """
                    if (!fileExists('reports/zap_report.json')) {
                        gate('OWASP ZAP no generó reporte')
                    } else {
                        def altos = contar('zap')
                        echo "OWASP ZAP: ${altos} alertas de riesgo ALTO"
                        if (altos > 0) { gate("OWASP ZAP detectó ${altos} alertas de riesgo alto") }
                    }
                }
            }
        }

        stage('Monitor (Prometheus / Grafana)') {
            when { environment name: 'ES_MAIN', value: 'true' }
            steps {
                sh '''
                    sleep 10
                    echo "== Target de Prometheus para TiendaSegura =="
                    curl -fsS "http://prometheus:9090/api/v1/query?query=up%7Bjob%3D%22tiendasegura%22%7D" \
                      | tee reports/prometheus-up.json || echo "Prometheus no disponible"
                    echo
                    echo "== Alertas activas =="
                    curl -fsS "http://prometheus:9090/api/v1/alerts" | tee reports/prometheus-alertas.json || true
                    echo
                    curl -fsS http://grafana:3000/api/health | tee reports/grafana-health.json || echo "Grafana no disponible"
                '''
            }
        }
    }

    post {
        always {
            sh 'python3 ci/seguridad.py resumen || true'
            archiveArtifacts artifacts: 'reports/**', allowEmptyArchive: true, fingerprint: true
            publishHTML(target: [allowMissing: true, alwaysLinkToLastBuild: true, keepAll: true,
                                 reportDir: 'reports', reportFiles: 'zap_report.html', reportName: 'Reporte OWASP ZAP'])
            publishHTML(target: [allowMissing: true, alwaysLinkToLastBuild: true, keepAll: true,
                                 reportDir: 'reports', reportFiles: 'bandit.html', reportName: 'Reporte Bandit'])
            script {
                // Las ramas de Dependabot se despliegan solo para probarlas: se eliminan al terminar
                if (env.ES_MAIN != 'true' && env.APP_CONTAINER) {
                    sh "docker rm -f ${env.APP_CONTAINER} >/dev/null 2>&1 || true"
                }
            }
        }
        success  { echo "OK: build ${env.BUILD_NUMBER} (${env.GIT_SHORT}) superó todos los controles de seguridad." }
        unstable { echo "ALERTA DE SEGURIDAD: build ${env.BUILD_NUMBER} con hallazgos (modo auditoría). Revisar reports/resumen-seguridad.md" }
        failure  { echo "ALERTA DE SEGURIDAD: build ${env.BUILD_NUMBER} detenido por quality gate o error. Revisar reports/resumen-seguridad.md" }
    }
}
