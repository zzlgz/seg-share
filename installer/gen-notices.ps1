<#
.SYNOPSIS
    生成 installer/LICENSES/THIRD-PARTY-NOTICES.txt，列出链接进 SegShare.exe 的第三方 crate 及许可证。

.DESCRIPTION
    用法（仓库根目录）：pwsh -NoProfile -File installer/gen-notices.ps1
    依赖：cargo、已解压到 cargo 注册表缓存或 vendor 目录的依赖源码；离线可运行，不联网。

    数据来源：
      - 依赖集合：cargo metadata --format-version 1 --offline --locked
        --filter-platform x86_64-pc-windows-msvc，从根包出发，只沿 dep_kinds 中 kind 为 null
        （普通依赖）的边遍历；其它平台的依赖不会出现。这与
        cargo tree -e normal --target x86_64-pc-windows-msvc --prefix none --no-dedupe 的集合一致。
      - 许可证：逐个读 crate 源码目录中 Cargo.toml 的 [package] 段 license / license-file 原文，
        读不到就写 UNKNOWN，不猜。不是手写清单。
      - 根包 SegShare 自身不列（GPL-3.0-only，见根目录 LICENSE）；dev-dependencies、build 依赖、
        Windows 导入库等离线构建文件不在其中。第三方 crate 的附加 license 文件请到其源码中查看。

    输出不含时间、主机名和本机路径，重复运行逐字节一致（UTF-8 无 BOM，LF 换行）。
#>
[CmdletBinding()]
param(
    # 仓库根目录，默认为本脚本上一级。
    [string]$RepoRoot = (Split-Path -Parent $PSScriptRoot),
    # 输出路径，默认 installer/LICENSES/THIRD-PARTY-NOTICES.txt。
    [string]$OutFile
)

$ErrorActionPreference = 'Stop'
if (-not $OutFile) { $OutFile = Join-Path $PSScriptRoot 'LICENSES\THIRD-PARTY-NOTICES.txt' }
$RepoRoot = (Resolve-Path -LiteralPath $RepoRoot).Path
$Target = 'x86_64-pc-windows-msvc'

$cargo = Get-Command cargo -ErrorAction SilentlyContinue
if (-not $cargo) { throw '找不到 cargo。' }

# 运行 cargo metadata（离线、锁定 Cargo.lock）；输出按行收集，避免原生 stderr 触发终止错误。
$raw = & $cargo.Source metadata --format-version 1 --offline --locked --filter-platform $Target --manifest-path (Join-Path $RepoRoot 'Cargo.toml') 2>&1
if ($LASTEXITCODE -ne 0) {
    $msg = ($raw | ForEach-Object { "$_" }) -join "`n"
    throw "cargo metadata 失败（退出码 $LASTEXITCODE）：`n$msg"
}
$meta = (($raw | ForEach-Object { "$_" }) -join "`n") | ConvertFrom-Json -Depth 64

$byId = @{}
foreach ($p in $meta.packages) { $byId[[string]$p.id] = $p }
$nodes = @{}
foreach ($n in $meta.resolve.nodes) { $nodes[[string]$n.id] = $n }
$rootId = [string]$meta.resolve.root
if (-not $rootId -or -not $nodes.ContainsKey($rootId)) { throw 'cargo metadata 里没有根包。' }

# 广度优先：只走普通依赖边（kind 为 null）。
$visited = New-Object 'System.Collections.Generic.List[string]'
$set = New-Object 'System.Collections.Generic.HashSet[string]'
$queue = New-Object 'System.Collections.Generic.Queue[string]'
$queue.Enqueue($rootId)
[void]$set.Add($rootId)
while ($queue.Count -gt 0) {
    $id = $queue.Dequeue()
    foreach ($dep in $nodes[$id].deps) {
        $normal = $false
        foreach ($k in $dep.dep_kinds) { if ($null -eq $k.kind -or "$($k.kind)" -eq '') { $normal = $true } }
        if (-not $normal) { continue }
        $next = [string]$dep.pkg
        if (-not $nodes.ContainsKey($next)) { throw "依赖节点缺少解析结果：$next" }
        if ($set.Add($next)) { $queue.Enqueue($next) }
    }
}
[void]$set.Remove($rootId)
foreach ($id in $nodes.Keys) { if ($set.Contains($id)) { $visited.Add($id) } }

# 读 Cargo.toml 的 [package] 段：license 或 license-file（简单状态机：只认 [package] 里的顶层键）。
function Read-PackageLicense {
    param([string]$ManifestPath)
    $lic = $null
    $licFile = $null
    if (-not (Test-Path -LiteralPath $ManifestPath)) { return @{ license = $null; license_file = $null } }
    $text = [IO.File]::ReadAllText($ManifestPath)
    # 只看原始（带注释的）文首到下一个表头之前？不，先按普通 TOML 读取，再处理多行/引号值。
    try {
        if (Get-Command ConvertFrom-Toml -ErrorAction SilentlyContinue) {
            $doc = $text | ConvertFrom-Toml -ErrorAction Stop
            if ($null -ne $doc.package) {
                $pkg = $doc.package
                if ($null -ne $pkg.license) { $lic = [string]$pkg.license }
                if ($null -ne $pkg.'license-file') { $licFile = [string]$pkg.'license-file' }
                return @{ license = $lic; license_file = $licFile }
            }
        }
    } catch { }
    $inPackage = $false
    foreach ($rawLine in ($text -split "`r?`n")) {
        $line = $rawLine.Trim()
        if ($line -match '^\[\[\s*([^\]]+?)\s*\]\]|^\[\s*([^\]]+?)\s*\]') {
            $name = if ($matches[1]) { $matches[1] } else { $matches[2] }
            $inPackage = ($name.Trim() -eq 'package')
            continue
        }
        if (-not $inPackage) { continue }
        if ($line -match '^license\s*=\s*(["''])(.*?)\1\s*(#.*)?$') { $lic = $matches[2] }
        elseif ($line -match '^license-file\s*=\s*(["''])(.*?)\1\s*(#.*)?$') { $licFile = $matches[2] }
    }
    return @{ license = $lic; license_file = $licFile }
}

$rows = New-Object System.Collections.Generic.List[object]
$missing = New-Object System.Collections.Generic.List[string]
foreach ($id in $visited) {
    $p = $byId[$id]
    if ([string]$p.source -notmatch '^registry\+') { continue }   # 只列来自包仓库的第三方 crate
    $licInfo = Read-PackageLicense -ManifestPath ([string]$p.manifest_path)
    $license = $null
    $licFile = $null
    if ($licInfo.license) { $license = [string]$licInfo.license }
    if ($licInfo.license_file) { $licFile = [string]$licInfo.license_file }
    if (-not $license -and $licFile) { $license = "license-file: $licFile" }
    if (-not $license) {
        $license = 'UNKNOWN (见其源码)'
        $missing.Add("$($p.name) $($p.version)")
    }
    $rows.Add([pscustomobject]@{
        Name        = [string]$p.name
        Version     = [string]$p.version
        License     = $license
        LicenseFile = if ($licFile) { $licFile } else { '' }
    })
}

# 排序：名字不区分大小写（再按原名），同名按版本；随后按 名字+版本+许可证 去重。
$sorted = @($rows | Sort-Object -Property @{ Expression = { $_.Name.ToLowerInvariant() }; Ascending = $true }, @{ Expression = { $_.Name }; Ascending = $true }, @{ Expression = { $_.Version }; Ascending = $true }, @{ Expression = { $_.License }; Ascending = $true })
$seen = @{}
$final = New-Object System.Collections.Generic.List[object]
foreach ($r in $sorted) {
    $key = "$($r.Name)`u{1}|$($r.Version)`u{1}|$($r.License)"
    if ($seen.ContainsKey($key)) { continue }
    $seen[$key] = $true
    $final.Add($r)
}

$nl = "`n"
$sb = New-Object System.Text.StringBuilder
[void]$sb.Append('SegShare 第三方声明（自动生成，请勿手工编辑）').Append($nl)
[void]$sb.Append('================================================').Append($nl).Append($nl)
[void]$sb.Append('本文件由 installer/gen-notices.ps1 自动生成；依赖变化后请重新运行该脚本。').Append($nl)
[void]$sb.Append("依赖集合：cargo metadata（离线、锁定 Cargo.lock、目标 $Target），从 SegShare 根包出发只沿普通依赖边收集。").Append($nl)
[void]$sb.Append('许可证：逐个读取各 crate 的 Cargo.toml 中 [package] 的 license / license-file 原文；读不到时写 UNKNOWN，不做推测。').Append($nl)
[void]$sb.Append('范围：只列第三方 crate 的普通依赖；不含 SegShare 自身、dev-dependencies、build 依赖与离线构建文件（如 Windows 导入库）。').Append($nl)
[void]$sb.Append('同名不同版本的 crate 分别列出；每个 crate 随附的独立许可证/声明文件请在其源码目录中查看。').Append($nl).Append($nl)
[void]$sb.Append("共 $($final.Count) 个第三方 crate，其中 UNKNOWN $($missing.Count) 个（见各项 license 字段）。").Append($nl).Append($nl)
foreach ($r in $final) {
    [void]$sb.Append("- $($r.Name) $($r.Version)，license: $($r.License)").Append($nl)
}
[void]$sb.Append($nl)
[void]$sb.Append('说明：').Append($nl)
[void]$sb.Append('- UNKNOWN (见其源码)：该 crate 的 Cargo.toml 中没有读到 license 或 license-file，请到对应版本的源码中查看随附条款；本清单不推测。').Append($nl)
[void]$sb.Append('- 许可证表达式按原文保留（例如 "MIT OR Apache-2.0" 表示可择一），未改写、未推断。').Append($nl)
[void]$sb.Append('- 本清单只覆盖 Cargo 依赖，不替代各 crate 自带的 NOTICE、COPYRIGHT 或独立许可证文件。').Append($nl)

$dir = Split-Path -Parent $OutFile
if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
[IO.File]::WriteAllBytes($OutFile, (New-Object System.Text.UTF8Encoding($false)).GetBytes($sb.ToString()))

Write-Host "已生成：$OutFile"
Write-Host "第三方 crate $($final.Count) 个，UNKNOWN $($missing.Count) 个。"
if ($missing.Count -gt 0) { Write-Host ("UNKNOWN: " + ($missing -join ', ')) }
