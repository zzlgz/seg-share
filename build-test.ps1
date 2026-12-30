# 构建并把新版放进免安装的测试目录，随后核对两处的校验值。
# 用法（在仓库根目录）：pwsh -File build-test.ps1
#
# 为什么要有这个脚本：测试目录 release\SegShare-<版本>-test\ 里的程序是手工复制过去的，
# 忘了复制就会拿旧程序去验收，还以为改动了没生效。这里把「构建 → 复制 → 核对」合成一步，
# 两处校验值不一致时直接报错，不让旧程序混过去。

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $MyInvocation.MyCommand.Path
$version = (Select-String -Path (Join-Path $repo 'Cargo.toml') -Pattern '^version\s*=\s*"([^"]+)"').Matches[0].Groups[1].Value
# 可执行文件名取自 [[bin]] 段，不是 [package] 的包名（两者大小写不同）。
$manifest = Get-Content -LiteralPath (Join-Path $repo 'Cargo.toml')
$binLine = [Array]::IndexOf($manifest, ($manifest | Where-Object { $_ -match '^\[\[bin\]\]' } | Select-Object -First 1))
$name = ($manifest[($binLine + 1)..($binLine + 3)] | Where-Object { $_ -match '^name\s*=' } | Select-Object -First 1) -replace '^name\s*=\s*"([^"]+)".*$', '$1'
if (-not $name) { throw '无法从 Cargo.toml 的 [[bin]] 段读出可执行文件名。' }
$built = Join-Path $repo "target\release\$name.exe"
$releaseRoot = Join-Path $repo 'release'
# 测试目录名带着里程碑标记（例如 SegShare-0.1.0-m2-test），标记不是规则，所以按形态查找，
# 不硬编码。恰好一个才用；没有或有多个都如实报告，由人决定。
$candidates = @(Get-ChildItem -LiteralPath $releaseRoot -Directory -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -like "$name-$version-*-test" })
if ($candidates.Count -ne 1) {
    $found = if ($candidates.Count -eq 0) { '一个也没找到' } else { ($candidates | ForEach-Object Name) -join '、' }
    throw "在 $releaseRoot 下按「$name-$version-*-test」查找测试目录：$found。请只保留一个，或先建好它（内核 core\mihomo.exe 是手工放进去的，不进仓库）。"
}
$testDir = $candidates[0].FullName
$target = Join-Path $testDir "$name.exe"

Push-Location $repo
try {
    Write-Host '构建 release……'
    cargo build --release
    if ($LASTEXITCODE -ne 0) { throw "cargo build --release 失败（退出码 $LASTEXITCODE）" }

    if (-not (Test-Path -LiteralPath $testDir)) {
        throw "测试目录不存在：$testDir。内核（core\mihomo.exe）是手工放进去的，不进仓库；请先建好目录再运行本脚本。"
    }

    # 目标文件被正在运行的实例占着时 Windows 不让覆盖。先如实报告，由人决定是否结束那个实例。
    $running = @(Get-Process -Name $name -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $target })
    if ($running.Count -gt 0) {
        $ids = ($running | ForEach-Object Id) -join ', '
        throw "测试目录里的程序正在运行（PID $ids），无法覆盖。请先从托盘退出它，再运行本脚本。"
    }

    Copy-Item -LiteralPath $built -Destination $target -Force
} finally {
    Pop-Location
}

$hashBuilt = (Get-FileHash -LiteralPath $built -Algorithm SHA256).Hash
$hashCopy = (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash
if ($hashBuilt -ne $hashCopy) {
    throw "复制后校验值不一致：构建 $hashBuilt，测试目录 $hashCopy。请勿使用测试目录里的程序。"
}

$stamp = (Get-Item -LiteralPath $target).LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss')
$size = [math]::Round((Get-Item -LiteralPath $target).Length / 1MB, 2)
Write-Host ""
Write-Host '测试目录已更新，校验值一致。' -ForegroundColor Green
Write-Host "  程序：$target"
Write-Host "  版本：$version    大小：${size}MB    构建时间：$stamp"
Write-Host "  SHA256：$($hashCopy.Substring(0, 16))…"
