Param(
  [Parameter(Mandatory=$true)] [string]$AwsAccountId,
  [Parameter(Mandatory=$true)] [string]$Region,
  [Parameter(Mandatory=$false)] [string]$RepositoryName = "login-anomaly-dashboard",
  [Parameter(Mandatory=$false)] [string]$ServiceName = "login-anomaly-apprunner"
)

Write-Host "Building Docker image..." -ForegroundColor Cyan
docker build -t $RepositoryName:latest .

aws ecr describe-repositories --repository-names $RepositoryName --region $Region 2>$null
if ($LASTEXITCODE -ne 0) {
  Write-Host "Creating ECR repository $RepositoryName" -ForegroundColor Yellow
  aws ecr create-repository --repository-name $RepositoryName --region $Region | Out-Null
}

$EcrUri = "$AwsAccountId.dkr.ecr.$Region.amazonaws.com/$RepositoryName:latest"
aws ecr get-login-password --region $Region | docker login --username AWS --password-stdin "$AwsAccountId.dkr.ecr.$Region.amazonaws.com"

docker tag $RepositoryName:latest $EcrUri
docker push $EcrUri

Write-Host "Creating/Updating App Runner service $ServiceName" -ForegroundColor Cyan

$ImageIdentifier = '{"ImageRepositoryType":"ECR","ImageIdentifier":"' + $EcrUri + '"}'

aws apprunner list-services --region $Region | Select-String $ServiceName > $null
if ($LASTEXITCODE -eq 0) {
  $ServiceArn = (aws apprunner list-services --region $Region | jq -r ".ServiceSummaryList[] | select(.ServiceName=='$ServiceName') | .ServiceArn")
  aws apprunner update-service --service-arn $ServiceArn --source-configuration ImageRepository=$ImageIdentifier,AutoDeploymentsEnabled=true --region $Region
} else {
  aws apprunner create-service --service-name $ServiceName --region $Region `
    --source-configuration ImageRepository=$ImageIdentifier,AutoDeploymentsEnabled=true,ImageConfiguration={Port=8501} `
    --instance-configuration Cpu=1vCPU,Memory=2GB
}

Write-Host "Done. Open the App Runner service URL once it becomes healthy." -ForegroundColor Green


