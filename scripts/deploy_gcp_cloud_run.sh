#!/usr/bin/env bash
set -euo pipefail

# Usage: ./scripts/deploy_gcp_cloud_run.sh <PROJECT_ID> <REGION>
PROJECT_ID=${1:?"PROJECT_ID required"}
REGION=${2:-us-central1}
REPO=app-images
IMAGE=login-anomaly-dashboard

echo "Building image..."
docker build -t ${IMAGE}:latest .

echo "Configuring Artifact Registry..."
gcloud artifacts repositories describe ${REPO} --location=${REGION} >/dev/null 2>&1 || \
gcloud artifacts repositories create ${REPO} --repository-format=docker --location=${REGION}

gcloud auth configure-docker ${REGION}-docker.pkg.dev -q

REMOTE=${REGION}-docker.pkg.dev/${PROJECT_ID}/${REPO}/${IMAGE}:latest
docker tag ${IMAGE}:latest ${REMOTE}
docker push ${REMOTE}

echo "Deploying to Cloud Run..."
gcloud run deploy ${IMAGE} \
  --image ${REMOTE} \
  --region ${REGION} \
  --platform managed \
  --port 8501 \
  --allow-unauthenticated

echo "Done. Run: gcloud run services describe ${IMAGE} --region ${REGION} --format='value(status.url)'"


