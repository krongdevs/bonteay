// Bonteay Zero-Knowledge Password Manager — Declarative Jenkins CI/CD Pipeline
// Builds a single all-in-one container image (Frontend + Spring Boot + Python Scanner + Nginx)
// and pushes it to GitHub Container Registry (ghcr.io/krongdevs/bonteay).
// Mirrors AngkorGate Jenkins conventions (docker-agent, ghcr-credentials, multi-arch BuildKit).

pipeline {
    agent { label 'docker-agent' }

    options {
        buildDiscarder(logRotator(numToKeepStr: '20', artifactNumToKeepStr: '5'))
        timestamps()
        timeout(time: 35, unit: 'MINUTES')
    }

    parameters {
        booleanParam(
            name: 'PUSH_TO_GHCR',
            defaultValue: true,
            description: 'Push built Bonteay single-container image to GitHub Container Registry (ghcr.io)'
        )
        string(
            name: 'IMAGE_TAG',
            defaultValue: '',
            description: 'Optional custom image tag override (e.g. 0.1.0 or edge)'
        )
        booleanParam(
            name: 'MULTI_ARCH',
            defaultValue: true,
            description: 'Build and push multi-arch (linux/amd64,linux/arm64) using BuildKit'
        )
        booleanParam(
            name: 'RUN_SMOKE_TEST',
            defaultValue: true,
            description: 'Boot single-container image and verify health, UI, runtime-config, and live EICAR scan via Nginx'
        )
        booleanParam(
            name: 'RUN_DEVSECOPS',
            defaultValue: true,
            description: 'Run lean secret and CVE/misconfig scans (Gitleaks + Trivy FS & Image)'
        )
        booleanParam(
            name: 'DEVSECOPS_STRICT',
            defaultValue: false,
            description: 'Fail build on High/Critical Trivy findings (Gitleaks secret findings always fail)'
        )
    }

    environment {
        REGISTRY         = 'ghcr.io'
        APP_IMAGE        = 'ghcr.io/krongdevs/bonteay'
        DOCKER_BUILDKIT  = '1'

        // Per-build identifiers so concurrent Jenkins builds never collide
        CI_NET           = "bonteay-ci-${env.BUILD_NUMBER}"
        CI_CONTAINER     = "bonteay-ci-${env.BUILD_NUMBER}"
        CI_IMAGE_SMOKE   = "bonteay:ci-${env.BUILD_NUMBER}"
        CI_BUILDX        = "bonteay-multiarch"
    }

    stages {
        stage('Prepare Metadata') {
            steps {
                script {
                    def shortSha = sh(script: 'git rev-parse --short=7 HEAD', returnStdout: true).trim()
                    def fullSha  = sh(script: 'git rev-parse HEAD', returnStdout: true).trim()
                    def rawBranch = (env.BRANCH_NAME ?: env.GIT_BRANCH ?: sh(
                        script: 'git rev-parse --abbrev-ref HEAD',
                        returnStdout: true
                    ).trim()).replaceFirst(/^origin\//, '')

                    def rawTag = (env.TAG_NAME ?: env.GIT_TAG ?: sh(
                        script: 'git describe --tags --exact-match HEAD 2>/dev/null || true',
                        returnStdout: true
                    ).trim())

                    def customTag = (params.IMAGE_TAG ?: '').trim()
                    if (customTag && !(customTag ==~ /^[A-Za-z0-9_.-]+$/)) {
                        error("Invalid IMAGE_TAG '${customTag}'. Allowed characters: [A-Za-z0-9_.-]")
                    }

                    def tags = ["sha-${shortSha}"]
                    if (rawBranch == 'main') {
                        tags << 'latest'
                    }

                    def semverMatch = (rawTag =~ /^v(\d+)\.(\d+)\.(\d+)(-[A-Za-z0-9.-]+)?$/)
                    if (semverMatch.matches()) {
                        def major = semverMatch[0][1]
                        def minor = semverMatch[0][2]
                        def patch = semverMatch[0][3]
                        def pre   = semverMatch[0][4]
                        tags << "${major}.${minor}.${patch}${pre ?: ''}"
                        if (!pre) {
                            tags << "${major}.${minor}"
                            if (major != '0') {
                                tags << "${major}"
                            }
                            if (!tags.contains('latest')) {
                                tags << 'latest'
                            }
                        }
                    } else if (rawTag ==~ /^v[A-Za-z0-9_.-]+$/) {
                        tags << rawTag.substring(1)
                    }
                    semverMatch = null

                    if (customTag) {
                        tags << customTag
                    }

                    env.GIT_SHORT_SHA = shortSha
                    env.GIT_FULL_SHA  = fullSha
                    env.GIT_REF_CLEAN = rawTag ?: rawBranch
                    env.IMAGE_TAGS    = tags.unique().join(' ')

                    echo "Commit: ${fullSha} (${env.GIT_REF_CLEAN})"
                    echo "Computed Docker tags: ${env.IMAGE_TAGS}"
                }
                sh '''
                    set +e
                    docker container prune -f >/dev/null 2>&1 || true
                    docker image prune -f >/dev/null 2>&1 || true
                    rm -rf reports && mkdir -p reports
                '''
            }
        }

        stage('DevSecOps — Secrets & FS Scan') {
            when {
                expression { return params.RUN_DEVSECOPS }
            }
            steps {
                sh '''
                    set -eu
                    mkdir -p reports

                    echo "=== [1/2] Gitleaks: Secret Scanning ==="
                    GITLEAKS_CID="bonteay-gitleaks-${BUILD_NUMBER}"
                    docker rm -f "$GITLEAKS_CID" >/dev/null 2>&1 || true
                    docker create --name "$GITLEAKS_CID" --entrypoint sh zricethezav/gitleaks:latest -c '
                        mkdir -p /reports && cd /src
                        gitleaks detect --source . --no-git --redact \
                          --report-format sarif --report-path /reports/gitleaks.sarif --exit-code 1
                    ' >/dev/null
                    docker cp . "$GITLEAKS_CID":/src
                    GITLEAKS_RC=0
                    docker start -a "$GITLEAKS_CID" || GITLEAKS_RC=$?
                    docker cp "$GITLEAKS_CID":/reports/gitleaks.sarif reports/gitleaks.sarif 2>/dev/null || true
                    docker rm -f "$GITLEAKS_CID" >/dev/null 2>&1 || true
                    if [ "$GITLEAKS_RC" -ne 0 ]; then
                        echo "ERROR: Gitleaks detected potential hardcoded secrets. Inspect reports/gitleaks.sarif."
                        exit 1
                    fi

                    echo "=== [2/2] Trivy: Dependencies & Dockerfile/Config ==="
                    TRIVY_FS_CID="bonteay-trivy-fs-${BUILD_NUMBER}"
                    docker rm -f "$TRIVY_FS_CID" >/dev/null 2>&1 || true
                    TRIVY_EXIT=0
                    if [ "${DEVSECOPS_STRICT:-false}" = "true" ]; then
                        TRIVY_EXIT=1
                    fi
                    docker create --name "$TRIVY_FS_CID" \
                      -v trivy-cache:/root/.cache \
                      --entrypoint sh aquasec/trivy:latest -c "
                        mkdir -p /reports && cd /src
                        trivy fs --scanners vuln,misconfig --severity HIGH,CRITICAL --ignore-unfixed \
                          --skip-dirs node_modules --skip-dirs target --skip-dirs .venv --skip-dirs reports --skip-dirs .git \
                          --format sarif --output /reports/trivy-fs.sarif --exit-code 0 .
                        trivy fs --skip-db-update --scanners vuln,misconfig --severity HIGH,CRITICAL --ignore-unfixed \
                          --skip-dirs node_modules --skip-dirs target --skip-dirs .venv --skip-dirs reports --skip-dirs .git \
                          --format table --exit-code ${TRIVY_EXIT} .
                      " >/dev/null
                    docker cp . "$TRIVY_FS_CID":/src
                    TRIVY_RC=0
                    docker start -a "$TRIVY_FS_CID" || TRIVY_RC=$?
                    docker cp "$TRIVY_FS_CID":/reports/trivy-fs.sarif reports/trivy-fs.sarif 2>/dev/null || true
                    docker rm -f "$TRIVY_FS_CID" >/dev/null 2>&1 || true
                    if [ "$TRIVY_RC" -ne 0 ] && [ "${DEVSECOPS_STRICT:-false}" = "true" ]; then
                        echo "ERROR: Trivy FS/Config found fixable HIGH/CRITICAL issues."
                        exit 1
                    fi
                '''
            }
        }

        stage('Test Python Scanner Core') {
            steps {
                sh '''
                    set -eu
                    docker run --rm \
                      -v "$(pwd)/scanner:/scanner:ro" \
                      -w /scanner \
                      python:3.12-slim \
                      python3 -m unittest discover -s tests -v
                '''
            }
        }

        stage('Test Backend (Maven)') {
            steps {
                sh '''
                    set -eu
                    docker run --rm \
                      -v "$(pwd)/backend:/app" \
                      -v bonteay-m2-cache:/root/.m2 \
                      -w /app \
                      maven:3.9.9-eclipse-temurin-21 \
                      mvn -B test
                '''
            }
        }

        stage('Typecheck Frontend (TypeScript)') {
            steps {
                sh '''
                    set -eu
                    docker run --rm \
                      -v "$(pwd)/frontend:/app" \
                      -w /app \
                      node:22-bookworm-slim \
                      sh -c 'npm ci --no-audit --no-fund && ./node_modules/.bin/tsc --noEmit'
                '''
            }
        }

        stage('Build Single Container Image') {
            steps {
                sh '''
                    set -eu
                    docker build \
                      --label "org.opencontainers.image.title=Bonteay" \
                      --label "org.opencontainers.image.description=Zero-Knowledge Password Manager + File Store + Python Malware Scanner" \
                      --label "org.opencontainers.image.revision=${GIT_FULL_SHA}" \
                      --label "org.opencontainers.image.source=https://github.com/krongdevs/bonteay" \
                      -t "$CI_IMAGE_SMOKE" \
                      .
                '''
            }
        }

        stage('DevSecOps — Image CVEs & SBOM (Trivy)') {
            when {
                expression { return params.RUN_DEVSECOPS }
            }
            steps {
                sh '''
                    set -eu
                    mkdir -p reports
                    TRIVY_IMG_CID="bonteay-trivy-img-${BUILD_NUMBER}"
                    docker rm -f "$TRIVY_IMG_CID" >/dev/null 2>&1 || true
                    TRIVY_EXIT=0
                    if [ "${DEVSECOPS_STRICT:-false}" = "true" ]; then
                        TRIVY_EXIT=1
                    fi
                    docker create --name "$TRIVY_IMG_CID" \
                      -v trivy-cache:/root/.cache \
                      -v /var/run/docker.sock:/var/run/docker.sock \
                      --entrypoint sh aquasec/trivy:latest -c "
                        mkdir -p /reports
                        trivy image --format cyclonedx --output /reports/sbom-bonteay.cdx.json --exit-code 0 '${CI_IMAGE_SMOKE}'
                        trivy image --skip-db-update --severity HIGH,CRITICAL --ignore-unfixed \
                          --format sarif --output /reports/trivy-image.sarif --exit-code 0 '${CI_IMAGE_SMOKE}'
                        trivy image --skip-db-update --severity HIGH,CRITICAL --ignore-unfixed \
                          --format table --exit-code ${TRIVY_EXIT} '${CI_IMAGE_SMOKE}'
                      " >/dev/null
                    TRIVY_RC=0
                    docker start -a "$TRIVY_IMG_CID" || TRIVY_RC=$?
                    docker cp "$TRIVY_IMG_CID":/reports/sbom-bonteay.cdx.json reports/sbom-bonteay.cdx.json 2>/dev/null || true
                    docker cp "$TRIVY_IMG_CID":/reports/trivy-image.sarif reports/trivy-image.sarif 2>/dev/null || true
                    docker rm -f "$TRIVY_IMG_CID" >/dev/null 2>&1 || true
                    if [ "$TRIVY_RC" -ne 0 ] && [ "${DEVSECOPS_STRICT:-false}" = "true" ]; then
                        echo "ERROR: Trivy Image found fixable HIGH/CRITICAL CVEs."
                        exit 1
                    fi
                '''
            }
        }

        stage('Smoke Test (Single Container)') {
            when {
                expression { return params.RUN_SMOKE_TEST }
            }
            steps {
                sh '''
                    set -eu
                    docker network create "$CI_NET"
                    docker run -d \
                      --name "$CI_CONTAINER" \
                      --network "$CI_NET" \
                      -e OIDC_ISSUER_URI="https://auth.example.com/oidc" \
                      -e OIDC_CLIENT_ID="bonteay-web" \
                      -e DEV_AUTH_ENABLED="true" \
                      "$CI_IMAGE_SMOKE" \
                      start-dev

                    WAIT_PASS=0
                    for i in $(seq 1 45); do
                        if docker exec "$CI_CONTAINER" curl -fsS http://127.0.0.1:8080/api/v1/health >/dev/null 2>&1; then
                            WAIT_PASS=1
                            break
                        fi
                        sleep 2
                    done

                    if [ "$WAIT_PASS" -ne 1 ]; then
                        docker logs "$CI_CONTAINER" || true
                        exit 1
                    fi

                    if ! docker exec -i "$CI_CONTAINER" sh <<'SMOKE_EOF'; then
set -eu
curl -fsS http://127.0.0.1:8080/api/v1/health | grep -Fq '"bonteay-backend"'
curl -fsS http://127.0.0.1:8082/internal/v1/health | grep -Fq '"bonteay-scanner"'
curl -fsS http://127.0.0.1:8080/runtime-config.js | grep -Fq '"bonteay-web"'
curl -fsS -o /dev/null -w "%{http_code}" http://127.0.0.1:8080/ | grep -Eq '^200$'

# End-to-end EICAR scan through Nginx -> Spring Boot -> Python Scanner
TOKEN="$(curl -fsS -X POST http://127.0.0.1:8080/api/v1/dev/token \
  -H 'Content-Type: application/json' \
  -d '{"email":"ci@bonteay.local","roles":["USER"]}' \
  | python3 -c 'import sys,json; print(json.load(sys.stdin)["accessToken"])')"
printf '%s' 'WDVPIVAlQEFQWzRcUFpYNTQoUF4pN0NDKTd9JEVJQ0FSLVNUQU5EQVJELUFOVElWSVJVUy1URVNULUZJTEUhJEgrSCo=' | base64 -d > /tmp/eicar.txt
curl -fsS -X POST http://127.0.0.1:8080/api/v1/scanner/scan \
  -H "Authorization: Bearer ${TOKEN}" \
  -F 'file=@/tmp/eicar.txt;filename=salary.pdf.exe' \
  | grep -Fq '"MALICIOUS"'
rm -f /tmp/eicar.txt
SMOKE_EOF
                        docker logs "$CI_CONTAINER" || true
                        exit 1
                    fi
                    echo "Smoke checks passed: backend, Python scanner, runtime-config.js, Next.js UI, and live EICAR scan."
                '''
            }
        }

        stage('Push Image to GHCR') {
            when {
                expression { return params.PUSH_TO_GHCR }
            }
            steps {
                withCredentials([usernamePassword(
                    credentialsId: 'ghcr-credentials',
                    usernameVariable: 'GHCR_USER',
                    passwordVariable: 'GHCR_TOKEN'
                )]) {
                    withEnv(["IS_MULTI_ARCH=${params.MULTI_ARCH ? 'true' : 'false'}"]) {
                        sh '''
                            set -eu
                            printf '%s' "$GHCR_TOKEN" | docker login "$REGISTRY" -u "$GHCR_USER" --password-stdin

                            if [ "$IS_MULTI_ARCH" = "true" ]; then
                                docker rm -f "$CI_CONTAINER" >/dev/null 2>&1 || true
                                docker network rm "$CI_NET" >/dev/null 2>&1 || true
                                docker rmi -f "$CI_IMAGE_SMOKE" >/dev/null 2>&1 || true

                                if ! docker buildx inspect "$CI_BUILDX" >/dev/null 2>&1; then
                                    docker buildx create --name "$CI_BUILDX" --driver docker-container
                                fi
                                docker buildx use "$CI_BUILDX"
                                if ! docker buildx inspect --bootstrap | grep -Fq "linux/arm64"; then
                                    docker run --privileged --rm tonistiigi/binfmt --install arm64 >/dev/null 2>&1 || true
                                    docker buildx inspect --bootstrap
                                fi

                                TAG_ARGS=""
                                for tag in $IMAGE_TAGS; do
                                    TAG_ARGS="$TAG_ARGS -t ${APP_IMAGE}:${tag}"
                                done

                                mkdir -p reports
                                # shellcheck disable=SC2086
                                docker buildx build \
                                  --platform linux/amd64,linux/arm64 \
                                  --provenance=false \
                                  --metadata-file reports/buildx-metadata.json \
                                  --label "org.opencontainers.image.title=Bonteay" \
                                  --label "org.opencontainers.image.revision=${GIT_FULL_SHA}" \
                                  --label "org.opencontainers.image.source=https://github.com/krongdevs/bonteay" \
                                  --push \
                                  $TAG_ARGS \
                                  .
                            else
                                for tag in $IMAGE_TAGS; do
                                    docker tag "$CI_IMAGE_SMOKE" "${APP_IMAGE}:${tag}"
                                    docker push "${APP_IMAGE}:${tag}"
                                done
                            fi
                        '''
                    }
                }
            }
        }
    }

    post {
        always {
            archiveArtifacts artifacts: 'reports/**', allowEmptyArchive: true, fingerprint: true
            sh '''
                set +e
                docker rm -f \
                  "bonteay-gitleaks-${BUILD_NUMBER}" \
                  "bonteay-trivy-fs-${BUILD_NUMBER}" \
                  "bonteay-trivy-img-${BUILD_NUMBER}" \
                  "$CI_CONTAINER" >/dev/null 2>&1 || true
                docker logout "$REGISTRY" >/dev/null 2>&1 || true
                docker network rm "$CI_NET" >/dev/null 2>&1 || true
                docker buildx prune --builder "$CI_BUILDX" -f --keep-storage=3GB >/dev/null 2>&1 || true
                docker rmi -f "$CI_IMAGE_SMOKE" >/dev/null 2>&1 || true
                for tag in ${IMAGE_TAGS:-}; do
                    docker rmi "${APP_IMAGE}:${tag}" >/dev/null 2>&1 || true
                done
                docker image prune -f >/dev/null 2>&1 || true
                docker builder prune -f --keep-storage=3GB >/dev/null 2>&1 || true
            '''
        }
    }
}
