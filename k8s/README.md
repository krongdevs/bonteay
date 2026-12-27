# Deploying Bonteay on K3s

Deploys the single-container `ghcr.io/krongdevs/bonteay` image (Nginx + Next.js + Spring Boot + loopback Python File Scanner) into a dedicated `bonteay` namespace on K3s.

## 1. Edit Domain & OIDC Settings

Update your domain and AngkorGate OIDC issuer in:
- `k8s/configmap.yaml` (`APP_URL`, `CORS_ALLOWED_ORIGINS`, `OIDC_*`)
- `k8s/ingress.yaml` (`host: bonteay.example.com` and optional `tls:` / `cert-manager`)

## 2. Create GHCR Pull Secret (if package is private)

```bash
kubectl create namespace bonteay --dry-run=client -o yaml | kubectl apply -f -

kubectl -n bonteay create secret docker-registry ghcr-pull-secret \
  --docker-server=ghcr.io \
  --docker-username="<GITHUB_USER>" \
  --docker-password="<GITHUB_PAT_READ_PACKAGES>"
```

## 3. Create Runtime Secrets (Recommended)

```bash
kubectl -n bonteay create secret generic bonteay-secrets \
  --from-literal=FILE_STORE_ENCRYPTION_KEY="$(openssl rand -base64 32)" \
  --from-literal=BONTEAY_SECURITY_TOTP_ENCRYPTION_KEY="$(openssl rand -base64 32)" \
  --from-literal=SCANNER_INTERNAL_TOKEN="$(openssl rand -hex 24)"
```

For production **PostgreSQL** mode, switch `args: ["start-dev"]` → `args: ["start"]` in `k8s/deployment.yaml` and add `DB_URL`, `DB_USERNAME`, and `DB_PASSWORD` to `bonteay-secrets` (see `k8s/secret.example.yaml`).

## 4. Deploy with Kustomize

```bash
kubectl apply -k k8s/
kubectl -n bonteay rollout status deployment/bonteay
kubectl -n bonteay get pods,svc,pvc,ingress
```

## Useful Commands

```bash
# View logs
kubectl -n bonteay logs -f deployment/bonteay

# Restart to pull latest image tag
kubectl -n bonteay rollout restart deployment/bonteay

# Verify Python scanner is healthy inside container (loopback-only)
kubectl -n bonteay exec deploy/bonteay -- curl -fsS http://127.0.0.1:8082/internal/v1/health
```
