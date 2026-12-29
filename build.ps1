param([string] $Destination = (Join-Path $PSScriptRoot 'bin'), [switch] $Test)
$ErrorActionPreference = 'Stop'
$framework = Join-Path $env:windir 'Microsoft.NET\Framework64\v4.0.30319'
if (-not (Test-Path -LiteralPath $framework)) { $framework = Join-Path $env:windir 'Microsoft.NET\Framework\v4.0.30319' }
$compiler = Join-Path $framework 'csc.exe'
if (-not (Test-Path -LiteralPath $compiler)) { throw 'The Windows .NET Framework compiler was not found.' }
$Destination = (New-Item -ItemType Directory -Path $Destination -Force).FullName
$base = @('/nologo','/codepage:65001','/platform:anycpu','/optimize+','/warn:4','/warnaserror+',
  '/langversion:5', ('/lib:' + $framework), ('/lib:' + (Join-Path $framework 'WPF')))
$icon = Join-Path $Destination 'SSHDesk.ico'
$iconMaker = Join-Path $Destination 'DrawIcon.exe'
Push-Location -LiteralPath $PSScriptRoot
try {
    $testDir = if (Test-Path -LiteralPath 'tests\DrawIcon.cs') { 'tests' } else { '.' }
    & $compiler @base /r:System.Drawing.dll "/out:$iconMaker" "$testDir\DrawIcon.cs"
    if ($LASTEXITCODE -ne 0) { throw 'Icon compiler failed.' }
    & $iconMaker $icon
    if ($LASTEXITCODE -ne 0) { throw 'Icon creation failed.' }
    $sources = @(Get-ChildItem -LiteralPath $PSScriptRoot -File -Filter '*.cs' | Where-Object { $_.Name -notin 'Tests.cs','Checks.cs','DedicatedTests.cs','ManagerTests.cs','HostedCheck.cs','DrawIcon.cs' } | Select-Object -ExpandProperty FullName)
    $app = @('/r:System.Drawing.dll','/r:System.Xaml.dll','/r:System.Security.dll','/r:WindowsBase.dll','/r:PresentationCore.dll','/r:PresentationFramework.dll',
      '/r:System.ServiceProcess.dll','/r:System.Management.dll','/r:Microsoft.CSharp.dll', '/r:System.Xml.dll','/r:System.Windows.Forms.dll',
      "/win32icon:$icon", "/resource:$icon,App.ico", '/resource:Main.xaml,Main.xaml', '/resource:Prompt.xaml,Prompt.xaml')
    $app += '/resource:Dedicated.xaml,Dedicated.xaml'
    $go = (Get-Command 'go.exe' -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
    $oldArch=$env:GOARCH
    $oldCgo=$env:CGO_ENABLED
    Push-Location -LiteralPath 'endpoint'
    try {
        $env:CGO_ENABLED='0'
        $mod=if (Test-Path -LiteralPath 'vendor/modules.txt') { '-mod=vendor' } else { '-mod=readonly' }
        if ($Test) {
            & $go test $mod -count=1 -timeout=60s ./...
            if ($LASTEXITCODE -ne 0) { throw 'SSH endpoint tests failed.' }
        }
        foreach ($platform in 'amd64','386','arm64') {
            $env:GOARCH=$platform
            $worker=Join-Path $Destination "SSHDeskEndpoint-$platform.exe"
            & $go build $mod -buildvcs=false -trimpath -ldflags '-s -w' -o $worker .
            if ($LASTEXITCODE -ne 0) { throw "Endpoint build failed for $platform" }
            $dest=[IO.File]::Create("$worker.gz")
            try {
                $gz=[IO.Compression.GZipStream]::new($dest,[IO.Compression.CompressionMode]::Compress)
                try { $bytes=[IO.File]::ReadAllBytes($worker); $gz.Write($bytes,0,$bytes.Length) } finally { $gz.Dispose() }
            } finally { $dest.Dispose() }
            $app += "/resource:$worker.gz,$platform.gz"
        }
    } finally {
        $env:GOARCH=$oldArch
        $env:CGO_ENABLED=$oldCgo
        Pop-Location
    }
    foreach ($arch in 'Win64','Win32','ARM64') {
        $package = Join-Path $PSScriptRoot "packages\OpenSSH-$arch-v10.4.0.0.msi"
        if (-not (Test-Path -LiteralPath $package)) {
            $name = Split-Path $package -Leaf
            $package = Join-Path $Destination $name
            if (-not (Test-Path -LiteralPath $package)) {
                Invoke-WebRequest -UseBasicParsing -Uri "https://github.com/PowerShell/Win32-OpenSSH/releases/download/10.4.0.0p1-Preview/$name" -OutFile $package
            }
        }
        $hash = (Get-FileHash -LiteralPath $package -Algorithm SHA256).Hash.ToLowerInvariant()
        if (-not (Select-String -LiteralPath 'Installer.cs' -SimpleMatch ('case "' + $arch + '": return "' + $hash + '";') -Quiet)) {
            throw "Unexpected digest for $arch"
        }
        $app += "/resource:$package,$arch.msi"
    }
    $exe = Join-Path $Destination 'SSHDesk.exe'
    & $compiler @base @app /target:winexe /win32manifest:app.manifest "/out:$exe" @sources
    if ($LASTEXITCODE -ne 0) { throw 'Application build failed.' }
    Write-Output $exe
    if ($Test) {
        $runner = Join-Path $Destination 'Tests.exe'
        & $compiler @base @app /target:exe /main:SSHDesk.Tests "/out:$runner" @sources "$testDir\Tests.cs" "$testDir\Checks.cs" "$testDir\DedicatedTests.cs" "$testDir\ManagerTests.cs"
        if ($LASTEXITCODE -ne 0) { throw 'Test build failed.' }
        & $runner $Destination
        if ($LASTEXITCODE -ne 0) { throw 'Tests failed.' }
    }
} finally { Pop-Location }

