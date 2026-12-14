# ---------------------------------------------------------------------------
# 把 ping-tool 打包成发布用的两个产物：
#   release\nikke-hosts-tool.exe   单文件 exe（内置运行时）
#   release\nikke-hosts-tool.zip   源码 + 嵌入式 Python
#
# 依赖：pyinstaller、一个能联网的 Python 3.8+
# 用法：powershell -ExecutionPolicy Bypass -File build.ps1
# ---------------------------------------------------------------------------
$ErrorActionPreference = "Stop"
$root = $PSScriptRoot
$tool = Join-Path $root "ping-tool"
$outDir = Join-Path $root "release"
$work = Join-Path $root "_build"
$stage = Join-Path $root "_stage"

$pyVersion = "3.12.10"
$pyZip = "python-$pyVersion-embed-amd64.zip"
$pyUrl = "https://www.python.org/ftp/python/$pyVersion/$pyZip"

Write-Host "==> 检查 PyInstaller" -ForegroundColor Cyan
python -m PyInstaller --version 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Host "    未安装，正在安装..." -ForegroundColor Yellow
    python -m pip install --disable-pip-version-check pyinstaller
    if ($LASTEXITCODE -ne 0) { throw "PyInstaller 安装失败" }
}

if (-not (Test-Path (Join-Path $root "assets\app.ico"))) {
    throw "找不到 assets\app.ico"
}

Write-Host "==> 打包单文件 exe" -ForegroundColor Cyan
# --runtime-tmpdir . : 解压到 exe 所在目录，绕开受限的 %TEMP%
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
python -m PyInstaller --onefile --console --clean --noconfirm `
    --name "nikke-hosts-tool" --runtime-tmpdir "." `
    --icon (Join-Path $root "assets\app.ico") `
    --distpath $outDir --workpath $work --specpath $work `
    (Join-Path $tool "nikke_ping_tool.py")
if ($LASTEXITCODE -ne 0) { throw "PyInstaller 打包失败" }
if (-not (Test-Path (Join-Path $outDir "nikke-hosts-tool.exe"))) {
    throw "没有生成 release\nikke-hosts-tool.exe"
}

Write-Host "==> 准备嵌入式 Python" -ForegroundColor Cyan
if (-not (Test-Path (Join-Path $tool "python\python.exe"))) {
    $tmp = Join-Path $work "py.zip"
    New-Item -ItemType Directory -Force -Path $work | Out-Null
    Write-Host "    下载 $pyUrl"
    Invoke-WebRequest -Uri $pyUrl -OutFile $tmp -UseBasicParsing
    if (-not (Test-Path $tmp)) { throw "下载嵌入式 Python 失败" }
    Expand-Archive -Path $tmp -DestinationPath (Join-Path $tool "python") -Force
    if (-not (Test-Path (Join-Path $tool "python\python.exe"))) {
        throw "嵌入式 Python 解压失败"
    }
}

Write-Host "==> 生成 zip 包" -ForegroundColor Cyan
if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
New-Item -ItemType Directory -Force -Path $stage | Out-Null
Copy-Item (Join-Path $tool "启动.bat")        $stage -Force
Copy-Item (Join-Path $tool "nikke_ping_tool.py") $stage -Force
Copy-Item (Join-Path $tool "python")          $stage -Recurse -Force
# 嵌入式 Python 的 ._pth 默认只包含运行时目录和标准库。
Copy-Item (Join-Path $tool "nkdb.py") (Join-Path $stage "python") -Force
& (Join-Path $stage "python\python.exe") -B -c "from nkdb import pak_names_file"
if ($LASTEXITCODE -ne 0) { throw "ZIP 内置 Python 无法加载 nkdb" }
Copy-Item (Join-Path $root "docs\使用说明.txt") $stage -Force -ErrorAction SilentlyContinue

$zipPath = Join-Path $outDir "nikke-hosts-tool.zip"
if (Test-Path $zipPath) { Remove-Item $zipPath -Force }
Compress-Archive -Path (Join-Path $stage "*") -DestinationPath $zipPath -CompressionLevel Optimal
if (-not (Test-Path $zipPath)) { throw "生成 zip 失败" }
Remove-Item $stage -Recurse -Force
Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue

Write-Host "==> 完成" -ForegroundColor Green
Get-ChildItem $outDir | Select-Object Name, @{n = "MB"; e = { [math]::Round($_.Length / 1MB, 1) } } | Format-Table -AutoSize
