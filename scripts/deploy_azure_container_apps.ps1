Param(
  [Parameter(Mandatory=$true)] [string]$ResourceGroup,
  [Parameter(Mandatory=$true)] [string]$RegistryName,
  [Parameter(Mandatory=$true)] [string]$Location,
  [Parameter(Mandatory=$false)] [string]$AppName = "login-anomaly",
  [Parameter(Mandatory=$false)] [string]$EnvName = "login-env"
)

$ImageName = "$RegistryName.azurecr.io/login-anomaly-dashboard:latest"

Write-Host "Building image..." -ForegroundColor Cyan
docker build -t login-anomaly-dashboard:latest .

az acr show -n $RegistryName -g $ResourceGroup 2>$null
if ($LASTEXITCODE -ne 0) {
  az acr create -n $RegistryName -g $ResourceGroup --sku Basic --location $Location
}

az acr login -n $RegistryName
docker tag login-anomaly-dashboard:latest $ImageName
docker push $ImageName

az extension add --name containerapp --upgrade -y

az group create -n $ResourceGroup -l $Location
az containerapp env create -g $ResourceGroup -n $EnvName --location $Location

az containerapp create -g $ResourceGroup -n $AppName \
  --image $ImageName \
  --environment $EnvName \
  --ingress external --target-port 8501 \
  --registry-server "$RegistryName.azurecr.io"

Write-Host "Done. Fetch URL with:" -ForegroundColor Green
Write-Host "az containerapp show -g $ResourceGroup -n $AppName --query 'properties.configuration.ingress.fqdn' -o tsv"


