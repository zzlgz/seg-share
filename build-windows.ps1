# SegShare 的构建入口。沿用上游的子命令，所有产出都出自这一个脚本。
#
# 入口是 build-windows.cmd（双击或命令行都行），它调用本脚本。
#   version    打印版本号
#   bump       补丁号加一（每次评估通过的优化升一次）
#   test       格式检查、静态检查、全部测试
#   portable   组装免安装目录 release\SegShare-<版本>-windows-x64-portable\
#   package    构建并产出：安装包、免安装压缩包、各自的 .sha256、免安装目录（同一个二进制）
#
# 版本号只在 Cargo.toml 里手改（bump 也只改它），Cargo.lock 由 cargo 同步。
# 安装包与免安装版用的是同一次构建出来的 SegShare.exe。
#
# 内核 core\mihomo.exe 不进 git：第一次用时从 Mihomo 官方 Release 下载固定版本并核对
# SHA-256，之后复用 tools\mihomo\ 下已核对的那份。校验值不一致就停下来，不往下走。
#
# 公开仓库：本脚本不含任何本机路径、内网地址或账户信息，可以提交。

param(
    [Parameter(Position = 0)][string]$Command = 'help',
    [string]$MihomoSource = ''   # 可选：已核对过的 mihomo.exe 的本地路径，用来跳过下载
)

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $repo

function Read-ManifestField([string]$key) {
    $line = Get-Content -LiteralPath (Join-Path $repo 'Cargo.toml') | Where-Object { $_ -match "^$key\s*=" } | Select-Object -First 1
    if ($line -match "=\s*`"([^`"]+)`"") { return $Matches[1] }
    throw "Cargo.toml 里找不到 $key"
}

$version = Read-ManifestField 'version'
# 可执行文件名取自 [[bin]] 段（SegShare），不是 [package] 的包名（segshare）。
$manifest = Get-Content -LiteralPath (Join-Path $repo 'Cargo.toml')
$binAt = [Array]::IndexOf($manifest, ($manifest | Where-Object { $_ -match '^\[\[bin\]\]' } | Select-Object -First 1))
$binName = ($manifest[($binAt + 1)..($binAt + 3)] | Where-Object { $_ -match '^name\s*=' } | Select-Object -First 1) -replace '^name\s*=\s*"([^"]+)".*$', '$1'
if (-not $binName) { throw '无法从 Cargo.toml 的 [[bin]] 段读出可执行文件名' }

# ---- 内核：固定版本 + 写死的校验值（技术方案第 7 节）----
$MihomoVersion = 'v1.19.34'
$MihomoSha256 = '3252ED9449C0E904FD07452B18366B90DA77E14A5696E567DE11D7839D6CF4B6'
$MihomoUrl = "https://github.com/MetaCubeX/mihomo/releases/download/$MihomoVersion/mihomo-windows-amd64-$MihomoVersion.zip"
$MihomoBytes = 61136384
$toolsDir = Join-Path $repo 'tools\mihomo'
$toolsExe = Join-Path $toolsDir 'mihomo.exe'

function Ensure-Mihomo {
    if ($MihomoSource) {
        if (-not (Test-Path -LiteralPath $MihomoSource)) { throw "找不到指定的内核：$MihomoSource" }
        $h = (Get-FileHash -LiteralPath $MihomoSource -Algorithm SHA256).Hash
        if ($h -ne $MihomoSha256) { throw "指定的内核校验值不对：$h（期望 $MihomoSha256）" }
        # 指定的就是缓存本身时不用复制（复制到自身会失败）。
        if ([IO.Path]::GetFullPath($MihomoSource) -ne [IO.Path]::GetFullPath($toolsExe)) {
            New-Item -ItemType Directory -Path $toolsDir -Force | Out-Null
            Copy-Item -LiteralPath $MihomoSource -Destination $toolsExe -Force
        }
        Write-Host "内核：已从指定路径采用，校验值一致。"
        return
    }
    if (Test-Path -LiteralPath $toolsExe) {
        $h = (Get-FileHash -LiteralPath $toolsExe -Algorithm SHA256).Hash
        if ($h -eq $MihomoSha256 -and (Get-Item -LiteralPath $toolsExe).Length -eq $MihomoBytes) {
            Write-Host "内核：复用已核对的 $toolsExe"
            return
        }
        Write-Warning "tools\mihomo\mihomo.exe 的校验值不对，重新下载。"
    }
    New-Item -ItemType Directory -Path $toolsDir -Force | Out-Null
    $zip = Join-Path $toolsDir 'mihomo-download.zip'
    Write-Host "下载内核 $MihomoVersion ……"
    Invoke-WebRequest -Uri $MihomoUrl -OutFile $zip -UseBasicParsing -TimeoutSec 600
    $extract = Join-Path $toolsDir 'extract'
    if (Test-Path -LiteralPath $extract) { Remove-Item -LiteralPath $extract -Recurse -Force }
    Expand-Archive -LiteralPath $zip -DestinationPath $extract -Force
    $exe = Get-ChildItem -LiteralPath $extract -Filter '*.exe' -Recurse | Select-Object -First 1
    if (-not $exe) { throw '下载的压缩包里没有可执行文件' }
    $h = (Get-FileHash -LiteralPath $exe.FullName -Algorithm SHA256).Hash
    if ($h -ne $MihomoSha256 -or $exe.Length -ne $MihomoBytes) {
        throw "下载的内核校验值不对（$h，$($exe.Length) 字节；期望 $MihomoSha256，$MihomoBytes 字节）。停下来查，不要用。"
    }
    Copy-Item -LiteralPath $exe.FullName -Destination $toolsExe -Force
    Remove-Item -LiteralPath $zip, $extract -Force -Recurse
    Write-Host "内核：已下载并核对。"
}

function Invoke-Cargo([string[]]$arguments) {
    cargo @arguments
    if ($LASTEXITCODE -ne 0) { throw "cargo $($arguments -join ' ') 失败（退出码 $LASTEXITCODE）" }
}

function Test-All {
    Write-Host '格式检查……';      Invoke-Cargo @('fmt', '--all', '--', '--check')
    Write-Host '静态检查……';      Invoke-Cargo @('clippy', '--all-targets', '--', '-D', 'warnings')
    Write-Host '测试……';          Invoke-Cargo @('test')
}

function Build-Release([switch]$ForDistribution) {
    Write-Host "构建 release $version ……"
    if ($ForDistribution) {
        # 只在这一次构建里生效：经环境变量传给 cargo，不改仓库里的任何配置文件。
        Add-BuildPathRemap
        $previous = $env:RUSTFLAGS
        try {
            $env:RUSTFLAGS = (@($previous) + $script:RemapArgs | Where-Object { $_ }) -join ' '
            Invoke-Cargo @('build', '--release')
        } finally {
            $env:RUSTFLAGS = $previous
        }
    } else {
        Invoke-Cargo @('build', '--release')
    }
    Ensure-Mihomo
}

# ---- 发制品的构建：可执行文件里不能带构建机的路径 ----
#
# Rust 默认把源码的绝对路径编进可执行文件（依赖库里 panic 位置、构建脚本生成的代码）。在本机构建
# 就是仓库路径、账户名和 Cargo 缓存目录——制品一发出去谁都看得到。发制品时把这些前缀改成固定的
# 占位名；本地调试构建（build-test.ps1、test 子命令）不改，带真实路径的报错对排查有用。
#
# 前缀都在运行时按当前环境算出来，脚本里不写任何本机路径（公开仓库）。
#   /cargo      Cargo 的缓存目录（CARGO_HOME，默认是用户目录下的 .cargo）
#   /segshare   仓库目录——源码与 target\release 都在它下面
#   /build      Cargo 的 target 目录，仅当它不在仓库里时才需要
function Add-BuildPathRemap {
    $cargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $env:USERPROFILE '.cargo' }
    # target 目录可能被配置到别处（CARGO_TARGET_DIR 或 .cargo\config.toml），以 cargo 自己报的为准。
    $targetDir = Join-Path $repo 'target'
    $metadata = & cargo metadata --format-version 1 --no-deps 2>$null | ConvertFrom-Json
    if ($metadata -and $metadata.target_directory) { $targetDir = [string]$metadata.target_directory }
    $pairs = [System.Collections.Generic.List[object]]::new()
    $pairs.Add(@{ from = $cargoHome; to = '/cargo' })
    $pairs.Add(@{ from = $repo; to = '/segshare' })
    if ([IO.Path]::GetFullPath($targetDir) -ne [IO.Path]::GetFullPath((Join-Path $repo 'target'))) {
        $pairs.Add(@{ from = $targetDir; to = '/build' })
    }
    $script:RemapArgs = @()
    foreach ($pair in $pairs) {
        $from = [IO.Path]::GetFullPath($pair.from).TrimEnd('\', '/')
        $script:RemapArgs += "--remap-path-prefix=$from=$($pair.to)"
    }
    Write-Host ("路径改写：" + (($pairs | ForEach-Object { $_.to }) -join '、'))
}

# 制品里不得出现构建机路径。按 UTF-8 与 UTF-16 两种编码、不分大小写地找用户目录与仓库目录的
# 绝对路径；命中就停，不让带本机信息的包流出去。这两条前缀都已被改成占位名，所以零容忍。
function Assert-NoBuildPaths([string]$exe) {
    $needles = @($env:USERPROFILE, $repo) |
        Where-Object { $_ } |
        ForEach-Object { [IO.Path]::GetFullPath($_).TrimEnd('\', '/') } |
        Sort-Object -Unique
    $bytes = [IO.File]::ReadAllBytes($exe)
    $texts = @(
        @{ name = 'UTF-8'; text = [Text.Encoding]::UTF8.GetString($bytes) },
        @{ name = 'UTF-16'; text = [Text.Encoding]::Unicode.GetString($bytes) }
    )
    $hits = [System.Collections.Generic.List[string]]::new()
    foreach ($needle in $needles) {
        foreach ($form in @($needle, $needle.Replace('\', '/'))) {
            $pattern = [regex]::Escape($form)
            foreach ($encoding in $texts) {
                $count = ([regex]::Matches($encoding.text, $pattern, 'IgnoreCase')).Count
                if ($count -gt 0) { $hits.Add("$form（$($encoding.name) $count 处）") }
            }
        }
    }
    if ($hits.Count -gt 0) {
        throw "可执行文件里出现了构建机的路径，不能打包：$(($hits | Sort-Object -Unique) -join '；')"
    }
    Write-Host '路径检查：可执行文件里没有构建机的路径。'
}

function New-Staging([string]$dir, [string]$exeSource) {
    if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
    New-Item -ItemType Directory -Path (Join-Path $dir 'core') -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $dir 'LICENSES') -Force | Out-Null
    Copy-Item -LiteralPath $exeSource -Destination (Join-Path $dir "$binName.exe") -Force
    Copy-Item -LiteralPath $toolsExe -Destination (Join-Path $dir 'core\mihomo.exe') -Force
    Get-ChildItem -LiteralPath (Join-Path $repo 'installer\LICENSES') -File | ForEach-Object {
        Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $dir 'LICENSES') -Force
    }
    # BUILDINFO.txt：版本、构建时间、内核版本、源码里 include_str! 的文件哈希（技术方案第 7 节）。
    $included = & rg -o --no-filename 'include_str!\(\s*"[^"]+"\s*\)' src 2>$null | ForEach-Object { if ($_ -match '"([^"]+)"') { $Matches[1] } } | Sort-Object -Unique
    $lines = @("SegShare $version", "built: $((Get-Date).ToString('yyyy-MM-dd HH:mm:ss'))", "mihomo: $MihomoVersion ($($MihomoSha256.Substring(0,16))…)", 'included:')
    foreach ($f in $included) { $p = Join-Path $repo "src\$f"; if (Test-Path $p) { $lines += "  $f $((Get-FileHash $p -Algorithm SHA256).Hash.Substring(0,16))…" } }
    Set-Content -LiteralPath (Join-Path $dir 'BUILDINFO.txt') -Value $lines -Encoding utf8
}

switch ($Command) {
    'version' { Write-Host $version }
    'bump' {
        $parts = $version.Split('.'); $parts[2] = [string]([int]$parts[2] + 1); $new = $parts -join '.'
        $mf = Join-Path $repo 'Cargo.toml'
        # 只换版本号那一行，其余字节与换行符原样保留：整文件重写会把 LF 变成 CRLF，制造无意义的差异。
        $raw = [IO.File]::ReadAllText($mf)
        $pattern = "(?m)^version\s*=\s*`"$([regex]::Escape($version))`""
        if (-not [regex]::IsMatch($raw, $pattern)) { throw "Cargo.toml 里找不到版本行 version = `"$version`"" }
        $updated = [regex]::Replace($raw, $pattern, "version = `"$new`"")
        [IO.File]::WriteAllText($mf, $updated, (New-Object Text.UTF8Encoding $false))
        Write-Host "版本 $version -> $new"
    }
    'test' { Test-All }
    'portable' {
        Build-Release -ForDistribution
        Assert-NoBuildPaths (Join-Path $repo "target\release\$binName.exe")
        $dir = Join-Path $repo "release\$binName-$version-windows-x64-portable"
        New-Staging $dir (Join-Path $repo "target\release\$binName.exe")
        Write-Host "免安装目录：$dir" -ForegroundColor Green
    }
    'package' {
        Build-Release -ForDistribution
        Assert-NoBuildPaths (Join-Path $repo "target\release\$binName.exe")
        $releaseDir = Join-Path $repo 'release'
        $portable = Join-Path $releaseDir "$binName-$version-windows-x64-portable"
        New-Staging $portable (Join-Path $repo "target\release\$binName.exe")
        $nsi = Join-Path $repo 'installer\SegShare.nsi'
        if (-not (Test-Path -LiteralPath $nsi)) { throw "找不到安装脚本 $nsi" }
        $makensis = 'C:\Program Files (x86)\NSIS\makensis.exe'
        if (-not (Test-Path -LiteralPath $makensis)) { $makensis = (Get-Command makensis -ErrorAction SilentlyContinue).Source; if (-not $makensis) { throw '找不到 makensis（NSIS 3.x）' } }
        # 接口约定见 installer/SegShare.nsi 文件头：/DSRC= 免安装目录，/DOUTDIR= 输出目录，
        # 安装包文件名由 .nsi 定为 SegShare_<版本>_x64-setup.exe。
        $setup = Join-Path $releaseDir "SegShare_${version}_x64-setup.exe"
        Write-Host "打包安装程序……"
        # .nsi 是不带 BOM 的 UTF-8（界面文字全是中文）。makensis 默认按系统代码页读，第 1 行就会报
        # 「Bad text encoding」，所以显式指定输入编码；仓库里的脚本因此不必带 BOM。
        & $makensis /V2 /INPUTCHARSET UTF8 "/DVERSION=$version" "/DSRC=$portable" "/DOUTDIR=$releaseDir" $nsi
        if ($LASTEXITCODE -ne 0) { throw "makensis 失败（退出码 $LASTEXITCODE）" }
        if (-not (Test-Path -LiteralPath $setup)) { throw "makensis 退出码为 0 但没有产出 $setup" }
        $sha = (Get-FileHash -LiteralPath $setup -Algorithm SHA256).Hash.ToLower()
        Set-Content -LiteralPath "$setup.sha256" -Value "$sha  $([IO.Path]::GetFileName($setup))" -Encoding ascii
        # 免安装压缩包：把免安装目录整个压成一个 zip，供不想安装的人直接解压运行。
        # 压缩包里保留顶层文件夹，解压后不会散一地。用的是系统自带的压缩库，不引入新依赖。
        $zip = Join-Path $releaseDir "SegShare-$version-windows-x64-portable.zip"
        if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip -Force }
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        [IO.Compression.ZipFile]::CreateFromDirectory($portable, $zip, [IO.Compression.CompressionLevel]::Optimal, $true)
        $zipSha = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLower()
        Set-Content -LiteralPath "$zip.sha256" -Value "$zipSha  $([IO.Path]::GetFileName($zip))" -Encoding ascii
        Write-Host "安装包：$setup" -ForegroundColor Green
        Write-Host "校验值：$sha"
        Write-Host "免安装压缩包：$zip" -ForegroundColor Green
        Write-Host "校验值：$zipSha"
        Write-Host "免安装目录：$portable" -ForegroundColor Green
    }
    default {
        Get-Content -LiteralPath $PSCommandPath | Select-Object -First 14 | ForEach-Object { $_ -replace '^#\s?', '' }
    }
}
