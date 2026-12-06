param(
    [Parameter(Mandatory = $true)]
    [string]$DatasetPath
)

$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
$datasetPath = (Resolve-Path -LiteralPath $DatasetPath).Path
$buildDir = Join-Path $projectRoot 'build'
$classesDir = Join-Path $buildDir 'classes'
$wekaJar = Join-Path $projectRoot 'src\main\webapp\WEB-INF\lib\weka.jar'
$trainerSource = Join-Path $projectRoot 'src\main\java\com\phishing\service\WekaModelTrainer.java'
$arffPath = Join-Path $buildDir 'phiusiil_url_features.arff'
$tempModel = Join-Path $buildDir 'phiusiil_phishing_model.model'
$runtimeModel = Join-Path $projectRoot 'src\main\webapp\WEB-INF\models\phishing_model.model'
$rootModel = Join-Path $projectRoot 'models\phishing_model.model'

if (-not (Test-Path -LiteralPath $wekaJar)) { throw "Weka jar not found: $wekaJar" }
if (-not (Test-Path -LiteralPath $runtimeModel)) { throw "Runtime model path not found: $runtimeModel" }

$jdkBin = $null
if ($env:JAVA_HOME -and (Test-Path (Join-Path $env:JAVA_HOME 'bin\javac.exe'))) {
    $jdkBin = Join-Path $env:JAVA_HOME 'bin'
} else {
    $javaRoot = Join-Path $env:ProgramFiles 'Java'
    if (Test-Path -LiteralPath $javaRoot) {
        $candidate = Get-ChildItem -LiteralPath $javaRoot -Directory -Filter 'jdk*' |
            Sort-Object Name -Descending | Select-Object -First 1
        if ($candidate) { $jdkBin = Join-Path $candidate.FullName 'bin' }
    }
}
if (-not $jdkBin -or -not (Test-Path (Join-Path $jdkBin 'javac.exe'))) {
    throw 'JDK not found. Install JDK 21+ or set JAVA_HOME, then rerun.'
}

New-Item -ItemType Directory -Force -Path $buildDir, $classesDir | Out-Null
$writer = [System.IO.StreamWriter]::new($arffPath, $false, [System.Text.UTF8Encoding]::new($false))
$written = 0
$skipped = 0
$keywords = @('login','verify','update','secure','account','banking','password','confirm','signin','wallet','paypal')
try {
    $writer.WriteLine('@relation phishing_detection')
    $writer.WriteLine()
    $writer.WriteLine('@attribute url_length numeric')
    $writer.WriteLine('@attribute dot_count numeric')
    $writer.WriteLine('@attribute hyphen_count numeric')
    $writer.WriteLine('@attribute digit_count numeric')
    $writer.WriteLine('@attribute has_https {0,1}')
    $writer.WriteLine('@attribute has_ip {0,1}')
    $writer.WriteLine('@attribute suspicious_keyword_count numeric')
    $writer.WriteLine('@attribute subdomain_count numeric')
    $writer.WriteLine('@attribute class {legitimate,phishing}')
    $writer.WriteLine()
    $writer.WriteLine('@data')

    foreach ($row in (Import-Csv -LiteralPath $datasetPath)) {
        $rawUrl = [string]$row.URL
        if ([string]::IsNullOrWhiteSpace($rawUrl)) { $skipped++; continue }
        $url = $rawUrl.Trim()
        if ($url -notmatch '(?i)^https?://') { $url = 'https://' + $url }

        $uri = $null
        if (-not [Uri]::TryCreate($url, [UriKind]::Absolute, [ref]$uri) -or
                [string]::IsNullOrWhiteSpace($uri.Host)) {
            $skipped++
            continue
        }

        $hostName = $uri.Host.ToLowerInvariant()
        $featureHost = $hostName
        if ($featureHost.StartsWith('www.')) { $featureHost = $featureHost.Substring(4) }
        $dotCount = ([regex]::Matches($featureHost, '\.')).Count
        $hyphenCount = ([regex]::Matches($featureHost, '-')).Count
        $digitCount = ([regex]::Matches($featureHost, '\d')).Count
        $isHttps = if ($uri.Scheme -ieq 'https') { 1 } else { 0 }
        $hasIp = 0
        if ($featureHost -match '^(?:\d{1,3}\.){3}\d{1,3}$') {
            $octets = $featureHost.Split('.')
            if (@($octets | Where-Object { [int]$_ -gt 255 }).Count -eq 0) { $hasIp = 1 }
        }

        $lowerUrl = $url.ToLowerInvariant()
        $keywordCount = 0
        foreach ($keyword in $keywords) {
            if ($lowerUrl.Contains($keyword)) { $keywordCount++ }
        }
        $subdomainCount = [Math]::Max(0, $featureHost.Split('.').Length - 2)

        $label = [string]$row.label
        if ($label -eq '1') { $className = 'legitimate' }
        elseif ($label -eq '0') { $className = 'phishing' }
        else { $skipped++; continue }

        $numbers = @(
            $lowerUrl.Length, $dotCount, $hyphenCount, $digitCount,
            $isHttps, $hasIp, $keywordCount, $subdomainCount
        )
        $values = ($numbers | ForEach-Object {
            ([double]$_).ToString('0.########', [Globalization.CultureInfo]::InvariantCulture)
        }) -join ','
        $writer.WriteLine("$values,$className")
        $written++
    }
} finally {
    $writer.Dispose()
}

if ($written -lt 1000) { throw "Only $written usable rows were converted; refusing to train." }
Write-Output "Converted $written labeled rows; skipped $skipped invalid rows."
Write-Output 'Evaluating 100-tree Random Forest on a stratified 80/20 holdout, then fitting final model...'

$javac = Join-Path $jdkBin 'javac.exe'
$java = Join-Path $jdkBin 'java.exe'
& $javac --release 21 -cp $wekaJar -d $classesDir $trainerSource
if ($LASTEXITCODE -ne 0) { throw 'Could not compile WekaModelTrainer.' }

& $java -Xmx4g -cp "$classesDir;$wekaJar" com.phishing.service.WekaModelTrainer $arffPath $tempModel
if ($LASTEXITCODE -ne 0) { throw 'Weka model training failed; deployed model was not replaced.' }

$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
Copy-Item -LiteralPath $runtimeModel -Destination (Join-Path $buildDir "phishing_model_backup-$stamp.model")
Copy-Item -LiteralPath $tempModel -Destination $runtimeModel -Force
if (Test-Path -LiteralPath $rootModel) { Copy-Item -LiteralPath $tempModel -Destination $rootModel -Force }
Write-Output "Updated runtime model: $runtimeModel"
Write-Output 'Restart/redeploy Tomcat before scanning with the new model.'