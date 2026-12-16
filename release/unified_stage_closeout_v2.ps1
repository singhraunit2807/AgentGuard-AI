# AgentGuard-AI: additive release preparation. Review before running.
# Stages a production-environment build WITHOUT assigning the live domain.
# No secret retrieval, global OS policy changes, public binary upload or promotion.
$ErrorActionPreference = 'Stop'
$homeDir = $env:USERPROFILE
$repo = 'singhraunit2807/AgentGuard-AI'
$revision = '7fb4be362bdfe1759455d085690d6a6c2e7e7efb'
$project = 'prj_5Q6vfGEcROpVvX6FKWl4dJFfj5sb'
$team = 'team_GsLA9WJPEsqWcbIrEv6vjsUE'
$work = Join-Path $homeDir ('AgentGuard-Unified-Stage-' + [Guid]::NewGuid().ToString('N'))
$sourceRoots = @(
    (Join-Path $homeDir 'AgentGuard-AI-Production'),
    (Join-Path $homeDir 'AgentGuard-AI-Public-Beta'),
    (Join-Path $homeDir 'AgentGuard-AI')
)
$manifest = @'
[{"path":"demo/.python-version","sha1":"97d25d3523713a20bb7fb089ffebf84b351d20c6"},{"path":"demo/.vercelignore","sha1":"a331810f9b7aba05f1186e9ff4e351fd4513cc87"},{"path":"demo/app.js","sha1":"43625a5e48696d32790887ce86b0a182fd63931f"},{"path":"demo/backend/__init__.py","sha1":"da39a3ee5e6b4b0d3255bfef95601890afd80709"},{"path":"demo/backend/analyzer/__init__.py","sha1":"da39a3ee5e6b4b0d3255bfef95601890afd80709"},{"path":"demo/backend/analyzer/archive_ingestion.py","sha1":"b84fb83741b6784cdf35b949938f0ae50a52530b"},{"path":"demo/backend/analyzer/ast_analyzer.py","sha1":"0bac9fa6218aeabca6b4439be3e1725d5a1a3507"},{"path":"demo/backend/analyzer/command_detector.py","sha1":"395c81b415be34c408c7b2235e6c80f9240c6451"},{"path":"demo/backend/analyzer/dependency_analyzer.py","sha1":"ee24a418321e15b8b26611fb27ab68ac6343a8cf"},{"path":"demo/backend/analyzer/dependency_graph.py","sha1":"bf623eebb7db1142107a4cfd55263990ad849344"},{"path":"demo/backend/analyzer/file_access_detector.py","sha1":"063b65899dcd470f277f03d30fced0f310979f30"},{"path":"demo/backend/analyzer/folder_ingestion.py","sha1":"ad1de9c44880dbf1caa6b25564d496a47ccb4d29"},{"path":"demo/backend/analyzer/github_ingestion.py","sha1":"398b9904c450b99e082836258d2b59d70aa3b6c6"},{"path":"demo/backend/analyzer/manifest_analyzer.py","sha1":"fdb535a6a1f40707e3c798ae591f639438121abb"},{"path":"demo/backend/analyzer/manifest_parser.py","sha1":"8bf3a15de57379951346b353984630daf3835aa1"},{"path":"demo/backend/analyzer/network_detector.py","sha1":"9d0cc08a4c4bbe6a3c57c66d6a7b31bd87497883"},{"path":"demo/backend/analyzer/obfuscation_detector.py","sha1":"def8d1cb9d9f7e64d3f0cb98d11c9b6c9698835c"},{"path":"demo/backend/analyzer/package_ai.py","sha1":"27656f39c530387a7e5b9b4f436df2d501030308"},{"path":"demo/backend/analyzer/package_analyzer.py","sha1":"d535706fde2ec68d6925d63b3f7b0de85f381b22"},{"path":"demo/backend/analyzer/package_dependencies.py","sha1":"63aad2ef1b3259d26361fb3aa4818d2056eedb2a"},{"path":"demo/backend/analyzer/package_snapshot.py","sha1":"7f161b37994e6eef0e5cbcb8bd44d56441581580"},{"path":"demo/backend/analyzer/static_analyzer.py","sha1":"5543b07c5dc20ceb9c7fa923c907ace14c467bd5"},{"path":"demo/backend/analyzer/structured_parser.py","sha1":"8cc2e84cb1ba4c63095eb4d2c9255b8114cc941c"},{"path":"demo/backend/analyzer/vulnerability_scanner.py","sha1":"a1ed0c0a1c62f2125704380226f79b1e4f74580a"},{"path":"demo/backend/api/__init__.py","sha1":"da39a3ee5e6b4b0d3255bfef95601890afd80709"},{"path":"demo/backend/api/account_integration.py","sha1":"2e25c82671560162807e4a170d9eb0398341c656"},{"path":"demo/backend/api/account_security.py","sha1":"243107d96daa14b3744ec9f67818d86e19f46395"},{"path":"demo/backend/api/api_guard.py","sha1":"cb776a20ab7f856f72cf833b6db2f949fef727f6"},{"path":"demo/backend/api/global_quota.py","sha1":"c42e793aedf6d6853b43abe6760ae3acdee37d28"},{"path":"demo/backend/api/response_security.py","sha1":"dac0f176bc94d19f2f0a1db904bb844aed4b7f5f"},{"path":"demo/backend/classifier/__init__.py","sha1":"da39a3ee5e6b4b0d3255bfef95601890afd80709"},{"path":"demo/backend/classifier/hybrid_policy.py","sha1":"6bbd23a32dff6a23e81f19dd30d0aa3dc73cc31f"},{"path":"demo/backend/classifier/model/skill_baseline.joblib","sha1":"01f3d54bc3484451870467f38d9baced2674be7a"},{"path":"demo/backend/classifier/model/skill_metrics.json","sha1":"080588ed9a5362eb42dc3ad86cf8a21dc4c39dd9"},{"path":"demo/backend/classifier/skill_classifier.py","sha1":"2cf12564040c737a5aca1ba4b66228d9062fbace"},{"path":"demo/backend/lockfile/__init__.py","sha1":"da39a3ee5e6b4b0d3255bfef95601890afd80709"},{"path":"demo/backend/lockfile/file_integrity.py","sha1":"fe11132adf8798b39d31b8025c7ed5e6568430e4"},{"path":"demo/frontend/agentguard-favicon.ico","sha1":"8ca4e89b89e7aafa40c7dcf601c4e7710e4c8125"},{"path":"demo/frontend/agentguard-favicon.png","sha1":"075669e9b96d0b0f209b2345e7970dc630b0c25d"},{"path":"demo/frontend/agentguard-icon-192.png","sha1":"a01d29e8d6bddc1126b06761d5b9d46dae1dc59e"},{"path":"demo/frontend/agentguard-icon-512.png","sha1":"322811d3b6c3580ab3b34173f2370dfbcede614d"},{"path":"demo/frontend/auth.build-lock.json","sha1":"3ef1e64e653701d604e0cd2d6bc775f93c20251f"},{"path":"demo/frontend/auth.bundle.js","sha1":"885325fdca3515c14098782bcf00a670525e26d5"},{"path":"demo/frontend/auth.entry.js","sha1":"81b0618a588a8f9d9f176157ee1905730d9737d7"},{"path":"demo/frontend/auth.workspace.bundle.js","sha1":"d63dd0161187acc8335c36bbbc9ff64352217020"},{"path":"demo/frontend/auth.workspace.entry.js","sha1":"dfbc0ab9ef1c439373175b8c4eed922f0ef18a79"},{"path":"demo/frontend/google72c38e84535edcb3.html","sha1":"d2067b76dbf4f45239ba080e533d9363cf2a00cc"},{"path":"demo/frontend/manifest.json","sha1":"2bf98475d2577107cef3ac0861cb134db4ddc89c"},{"path":"demo/frontend/robots.txt","sha1":"6582c13aa24d32d42d892e2bbc1df8269d700317"},{"path":"demo/frontend/sitemap.xml","sha1":"fe356ff0c57511ce684b167df5ed13952a0361e2"},{"path":"demo/index.html","sha1":"b07e72d8555206ff739a1fe81607cf3f4e4165f4"},{"path":"demo/requirements.txt","sha1":"ff4bebe8148e09a04c80df32f4c1daf79688a657"},{"path":"demo/style.css","sha1":"1c5760887e1cae3f1135b60fa195799741a81daa"},{"path":"demo/test_account_security.py","sha1":"630e593272a6079de776bb53ddc6f25444d31dda"},{"path":"demo/test_mandatory_login.py","sha1":"c794e6d1b3b8ac124b3a8aa01bc604770cf3a545"},{"path":"demo/test_phase19_vulnerabilities.py","sha1":"451301fa797a34b17aff9ac1b91b9f4b7643cd40"},{"path":"demo/test_phase20_github.py","sha1":"7b32c7aea41b64ceda51d5c58dd9b64c1d0e69e2"},{"path":"demo/test_raunit_account_overview.py","sha1":"0d5a85c90084a40a4ac9ea75d2d645b36a4ebbf1"},{"path":"demo/test_seo_public.py","sha1":"ade27372624cd5b445e385fc7e78a0aff284450e"},{"path":"demo/vercel.json","sha1":"26f90493dcdb3b7427f180d482c3f0f4cf640fd5"}]
'@ | ConvertFrom-Json
$patches = @'
[{"path":"demo/app.py","blob":"f92918925012498febd216a9dac4b05a003bb413"},{"path":"demo/frontend/auth.html","blob":"483c6e350ef82d04b9e9c672ab2d24ca7fcf1cf0"},{"path":"demo/frontend/index.html","blob":"3b63da85d6c6e9bab7de4d5672e373c61874a66e"},{"path":"demo/frontend/auth.landing.js","blob":"41ecf436db9a0c861f9f1f71738dc361da82514d"}]
'@ | ConvertFrom-Json
$report = [ordered]@{
    live_production = 'UNCHANGED_BY_SCRIPT'
    dashboard_stage = 'NOT_STARTED'
    authenticated_browser = 'PENDING_REAL_SIGN_IN'
    authenticated_scans = 'PENDING_REAL_SCAN'
    independent_llm = 'PENDING_DATASET_AND_PROVENANCE'
    redistribution = 'REVIEW_REQUIRED'
    desktop_public = 'WITHHELD'
    system_wide = 'NOT_IMPLEMENTED'
}
New-Item -ItemType Directory -Path $work | Out-Null
$reportPath = Join-Path $work 'release-report.json'
try {
    foreach ($cmd in @('gh','git','vercel')) {
        if (!(Get-Command $cmd -ErrorAction SilentlyContinue)) { throw "Required existing CLI not found: $cmd" }
    }
    $baseline = 'e1b39ff20ad0305f17fcd16534b76d765f9c4f3a'
    $utf8 = New-Object System.Text.UTF8Encoding($false,$true)
    $sha = [System.Security.Cryptography.SHA1]::Create()
    function Test-ExactBytes([byte[]]$bytes, [string]$expected, [string]$destination) {
        $digest = [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-','').ToLowerInvariant()
        if ($digest -ne $expected) { return $false }
        [IO.Directory]::CreateDirectory((Split-Path -Parent $destination)) | Out-Null
        [IO.File]::WriteAllBytes($destination,$bytes)
        return $true
    }
    function Restore-Exact([byte[]]$bytes, $item, [string]$destination) {
        if (Test-ExactBytes $bytes $item.sha1 $destination) { return $true }
        # Only text files may be checked in alternative newline formats.
        if ($item.path -notmatch '\.(py|js|json|html|css|txt)$|/\.python-version$|/\.vercelignore$') { return $false }
        try {
            $text = $utf8.GetString($bytes)
            $lf = $text.Replace("`r`n","`n")
            foreach ($variant in @($lf,$lf.Replace("`n","`r`n"))) {
                if (Test-ExactBytes ($utf8.GetBytes($variant)) $item.sha1 $destination) { return $true }
            }
        } catch { return $false }
        return $false
    }
    $missing = @()
    $recovered = 0
    try {
        foreach ($item in $manifest) {
            $dest = Join-Path $work $item.path
            $found = $false
            foreach ($root in $sourceRoots) {
                foreach ($relative in @($item.path,($item.path -replace '^demo/',''))) {
                    $candidate = Join-Path $root $relative
                    if (Test-Path -LiteralPath $candidate -PathType Leaf) {
                        if (Restore-Exact ([IO.File]::ReadAllBytes($candidate)) $item $dest) {
                            $found = $true
                            break
                        }
                    }
                }
                if ($found) { break }
            }
            if (!$found) {
                try {
                    $data = gh api "repos/$repo/contents/$($item.path)?ref=$baseline" --jq '.content' 2>$null
                    if ($LASTEXITCODE -eq 0 -and $null -ne $data) {
                        $bytes = [Convert]::FromBase64String(($data -join ''))
                        $found = Restore-Exact $bytes $item $dest
                        if ($found) { $recovered++; Write-Host "RECOVERED: $($item.path)" }
                    }
                } catch { $found = $false }
            }
            if (!$found) { $missing += $item.path; continue }
            if ((Get-FileHash -LiteralPath $dest -Algorithm SHA1).Hash.ToLowerInvariant() -ne $item.sha1) {
                $missing += $item.path
            }
        }
    } finally { $sha.Dispose() }
    $report.recovered_from_github = $recovered
    $report.unverified_files = @($missing)
    if ($missing.Count -gt 0) {
        foreach ($name in $missing) { Write-Host "UNVERIFIED: $name" }
        throw "$($missing.Count) original file(s) unavailable or mismatched. No deployment attempted."
    }
    Write-Host 'PASS: 60 unchanged deployed source files verified'
    foreach ($item in $patches) {
        $dest = Join-Path $work $item.path
        $data = gh api "repos/$repo/contents/$($item.path)?ref=$revision" --jq '.content'
        if ($LASTEXITCODE -ne 0 -or !$data) { throw "GitHub fetch failed: $($item.path)" }
        [IO.Directory]::CreateDirectory((Split-Path -Parent $dest)) | Out-Null
        [IO.File]::WriteAllBytes($dest,[Convert]::FromBase64String(($data -join '')))
        $hash = git hash-object --no-filters -- "$dest"
        if ($LASTEXITCODE -ne 0 -or $hash -ne $item.blob) { throw "Dashboard patch mismatch: $($item.path)" }
    }
    Write-Host 'PASS: 4 reviewed dashboard source files verified'
    $link = Join-Path $work '.vercel'
    [IO.Directory]::CreateDirectory($link) | Out-Null
    $json = @{projectId=$project;orgId=$team;projectName='agentguard-ai-public-beta'} | ConvertTo-Json -Compress
    [IO.File]::WriteAllText((Join-Path $link 'project.json'),$json,(New-Object Text.UTF8Encoding($false)))
    $report.dashboard_stage = 'SOURCE_VERIFIED'
    # The CLI's production environment is used internally; no environment values are read.
    $report.dashboard_stage = 'STAGING_REQUESTED'
    & vercel deploy --prod --skip-domain --cwd "$work" --scope singhraunit2807 --yes
    if ($LASTEXITCODE -ne 0) { throw 'Staged deployment failed. Do not promote.' }
    $report.dashboard_stage = 'CLI_SUCCESS_VERIFY_DEPLOYMENT_URL'
    Write-Host 'PASS: Staging CLI completed; verify the staged URL and browser login before any promotion.'
} catch {
    $report.dashboard_stage = 'CHECK_REQUIRED'
    $report.stage_note = $_.Exception.Message
    Write-Host ('CHECK REQUIRED: ' + $_.Exception.Message)
}
$dataset = Join-Path $homeDir 'Downloads\AgentGuard-Independent-Evaluation.csv'
if (Test-Path -LiteralPath $dataset -PathType Leaf) {
    $report.independent_llm = 'DATASET_PRESENT_PROVENANCE_AND_EVALUATION_PENDING'
    $report.dataset_sha256 = (Get-FileHash -LiteralPath $dataset -Algorithm SHA256).Hash
} 
$package = Join-Path $homeDir 'AgentGuard-Desktop-Build-93dwmdqw\AgentGuard-Desktop.zip'
if (Test-Path -LiteralPath $package -PathType Leaf) {
    $hash = (Get-FileHash -LiteralPath $package -Algorithm SHA256).Hash.ToLowerInvariant()
    $report.desktop_archive_sha256 = $hash
    $report.desktop_archive_integrity = if ($hash -eq 'fdc4219e8b411dc83769b60f16cbb8cba2716a6ccc05b85c3a8a0e5febb0da17') {'MATCH'} else {'MISMATCH'}
}
$report | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $reportPath -Encoding UTF8
Write-Host "Report: $reportPath"
Write-Host 'No production promotion, public binary release or Windows policy changes performed.'
