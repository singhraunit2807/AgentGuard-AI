$ErrorActionPreference = 'Stop'
$env:Path += ";$env:APPDATA\npm"
$repo = 'singhraunit2807/AgentGuard-AI'
$rev = '78e5f3ab89e8801b649d2b0c9fbeea63b13689fd'
$manifest = @'
[{"path":"demo/.python-version","sha1":"97d25d3523713a20bb7fb089ffebf84b351d20c6"},{"path":"demo/.vercelignore","sha1":"a331810f9b7aba05f1186e9ff4e351fd4513cc87"},{"path":"demo/app.js","sha1":"43625a5e48696d32790887ce86b0a182fd63931f"},{"path":"demo/app.py","sha1":"49351e869a1f71f883150811a9d0913014730966"},{"path":"demo/backend/__init__.py","sha1":"da39a3ee5e6b4b0d3255bfef95601890afd80709"},{"path":"demo/backend/analyzer/__init__.py","sha1":"da39a3ee5e6b4b0d3255bfef95601890afd80709"},{"path":"demo/backend/analyzer/archive_ingestion.py","sha1":"b84fb83741b6784cdf35b949938f0ae50a52530b"},{"path":"demo/backend/analyzer/ast_analyzer.py","sha1":"0bac9fa6218aeabca6b4439be3e1725d5a1a3507"},{"path":"demo/backend/analyzer/command_detector.py","sha1":"395c81b415be34c408c7b2235e6c80f9240c6451"},{"path":"demo/backend/analyzer/dependency_analyzer.py","sha1":"ee24a418321e15b8b26611fb27ab68ac6343a8cf"},{"path":"demo/backend/analyzer/dependency_graph.py","sha1":"bf623eebb7db1142107a4cfd55263990ad849344"},{"path":"demo/backend/analyzer/file_access_detector.py","sha1":"063b65899dcd470f277f03d30fced0f310979f30"},{"path":"demo/backend/analyzer/folder_ingestion.py","sha1":"ad1de9c44880dbf1caa6b25564d496a47ccb4d29"},{"path":"demo/backend/analyzer/github_ingestion.py","sha1":"398b9904c450b99e082836258d2b59d70aa3b6c6"},{"path":"demo/backend/analyzer/manifest_analyzer.py","sha1":"fdb535a6a1f40707e3c798ae591f639438121abb"},{"path":"demo/backend/analyzer/manifest_parser.py","sha1":"8bf3a15de57379951346b353984630daf3835aa1"},{"path":"demo/backend/analyzer/network_detector.py","sha1":"9d0cc08a4c4bbe6a3c57c66d6a7b31bd87497883"},{"path":"demo/backend/analyzer/obfuscation_detector.py","sha1":"def8d1cb9d9f7e64d3f0cb98d11c9b6c9698835c"},{"path":"demo/backend/analyzer/package_ai.py","sha1":"27656f39c530387a7e5b9b4f436df2d501030308"},{"path":"demo/backend/analyzer/package_analyzer.py","sha1":"d535706fde2ec68d6925d63b3f7b0de85f381b22"},{"path":"demo/backend/analyzer/package_dependencies.py","sha1":"63aad2ef1b3259d26361fb3aa4818d2056eedb2a"},{"path":"demo/backend/analyzer/package_snapshot.py","sha1":"7f161b37994e6eef0e5cbcb8bd44d56441581580"},{"path":"demo/backend/analyzer/static_analyzer.py","sha1":"e7917dc7a87e0e250a4885e65c3ed6ea780b8223"},{"path":"demo/backend/analyzer/structured_parser.py","sha1":"8cc2e84cb1ba4c63095eb4d2c9255b8114cc941c"},{"path":"demo/backend/analyzer/vulnerability_scanner.py","sha1":"a1ed0c0a1c62f2125704380226f79b1e4f74580a"},{"path":"demo/backend/api/__init__.py","sha1":"da39a3ee5e6b4b0d3255bfef95601890afd80709"},{"path":"demo/backend/api/account_integration.py","sha1":"2e25c82671560162807e4a170d9eb0398341c656"},{"path":"demo/backend/api/account_security.py","sha1":"243107d96daa14b3744ec9f67818d86e19f46395"},{"path":"demo/backend/api/api_guard.py","sha1":"cb776a20ab7f856f72cf833b6db2f949fef727f6"},{"path":"demo/backend/api/global_quota.py","sha1":"c42e793aedf6d6853b43abe6760ae3acdee37d28"},{"path":"demo/backend/api/response_security.py","sha1":"968a3c0c65356c0b3716924b67a5c0806a5ee636"},{"path":"demo/backend/api/sandbox_receipts.py","sha1":"51255dd24b3fd4d57dc868ad9d83b8cf86229a0f"},{"path":"demo/backend/classifier/__init__.py","sha1":"da39a3ee5e6b4b0d3255bfef95601890afd80709"},{"path":"demo/backend/classifier/hybrid_policy.py","sha1":"6bbd23a32dff6a23e81f19dd30d0aa3dc73cc31f"},{"path":"demo/backend/classifier/model/skill_baseline.joblib","sha1":"01f3d54bc3484451870467f38d9baced2674be7a"},{"path":"demo/backend/classifier/model/skill_metrics.json","sha1":"080588ed9a5362eb42dc3ad86cf8a21dc4c39dd9"},{"path":"demo/backend/classifier/skill_classifier.py","sha1":"2cf12564040c737a5aca1ba4b66228d9062fbace"},{"path":"demo/backend/lockfile/__init__.py","sha1":"da39a3ee5e6b4b0d3255bfef95601890afd80709"},{"path":"demo/backend/lockfile/file_integrity.py","sha1":"fe11132adf8798b39d31b8025c7ed5e6568430e4"},{"path":"demo/frontend/agentguard-favicon.ico","sha1":"8ca4e89b89e7aafa40c7dcf601c4e7710e4c8125"},{"path":"demo/frontend/agentguard-favicon.png","sha1":"075669e9b96d0b0f209b2345e7970dc630b0c25d"},{"path":"demo/frontend/agentguard-icon-192.png","sha1":"a01d29e8d6bddc1126b06761d5b9d46dae1dc59e"},{"path":"demo/frontend/agentguard-icon-512.png","sha1":"322811d3b6c3580ab3b34173f2370dfbcede614d"},{"path":"demo/frontend/auth.build-lock.json","sha1":"3ef1e64e653701d604e0cd2d6bc775f93c20251f"},{"path":"demo/frontend/auth.bundle.js","sha1":"885325fdca3515c14098782bcf00a670525e26d5"},{"path":"demo/frontend/auth.entry.js","sha1":"81b0618a588a8f9d9f176157ee1905730d9737d7"},{"path":"demo/frontend/auth.html","sha1":"9b5b0a6df4fee9922f5e41f96d509d6d4ffa222e"},{"path":"demo/frontend/auth.landing.js","sha1":"1276bfa59b652b0431111dfe4d61bdf6ec5b116f"},{"path":"demo/frontend/auth.workspace.bundle.js","sha1":"d63dd0161187acc8335c36bbbc9ff64352217020"},{"path":"demo/frontend/auth.workspace.entry.js","sha1":"dfbc0ab9ef1c439373175b8c4eed922f0ef18a79"},{"path":"demo/frontend/google72c38e84535edcb3.html","sha1":"d2067b76dbf4f45239ba080e533d9363cf2a00cc"},{"path":"demo/frontend/index.html","sha1":"d7b21d62ace06f589c76239441126932d4cc2dc7"},{"path":"demo/frontend/manifest.json","sha1":"2bf98475d2577107cef3ac0861cb134db4ddc89c"},{"path":"demo/frontend/robots.txt","sha1":"6582c13aa24d32d42d892e2bbc1df8269d700317"},{"path":"demo/frontend/sitemap.xml","sha1":"fe356ff0c57511ce684b167df5ed13952a0361e2"},{"path":"demo/index.html","sha1":"b07e72d8555206ff739a1fe81607cf3f4e4165f4"},{"path":"demo/requirements.txt","sha1":"ff4bebe8148e09a04c80df32f4c1daf79688a657"},{"path":"demo/style.css","sha1":"1c5760887e1cae3f1135b60fa195799741a81daa"},{"path":"demo/test_account_security.py","sha1":"630e593272a6079de776bb53ddc6f25444d31dda"},{"path":"demo/test_mandatory_login.py","sha1":"c794e6d1b3b8ac124b3a8aa01bc604770cf3a545"},{"path":"demo/test_phase19_vulnerabilities.py","sha1":"451301fa797a34b17aff9ac1b91b9f4b7643cd40"},{"path":"demo/test_phase20_github.py","sha1":"7b32c7aea41b64ceda51d5c58dd9b64c1d0e69e2"},{"path":"demo/test_plain_text_scanner.py","sha1":"abef81871c25ef02d77e2aeca9a7d2f2c59ea990"},{"path":"demo/test_raunit_account_overview.py","sha1":"0d5a85c90084a40a4ac9ea75d2d645b36a4ebbf1"},{"path":"demo/test_sandbox_receipts.py","sha1":"fb4cd259fa273aa66c416f983dc5daa391f5c0f4"},{"path":"demo/test_seo_public.py","sha1":"ade27372624cd5b445e385fc7e78a0aff284450e"},{"path":"demo/vercel.json","sha1":"26f90493dcdb3b7427f180d482c3f0f4cf640fd5"}]
'@ | ConvertFrom-Json
$patches = @'
[{"path":"demo/backend/api/account_integration.py","blob":"76ed56309e5213db7c49426879dd9ad5062c48db"},{"path":"demo/frontend/auth.bundle.js","blob":"04fadebcc1b384aea7b7a3665b96014c3e3c5e37"},{"path":"demo/frontend/auth.entry.js","blob":"6ebfa4ec2847da8bfbd2d1b20b0598ee5bec0bd9"},{"path":"demo/frontend/index.html","blob":"53f6690f7214dd65a995d4a7a32708a6b8e1d922"}]
'@ | ConvertFrom-Json
$work = Join-Path $HOME ('AgentGuard-Admin-Badge-Stage-' + [Guid]::NewGuid().ToString('N'))
function Run-Checked {
    param([string]$Command,[string[]]$Arguments)
    & $Command @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Command failed (exit $LASTEXITCODE)" }
}
foreach ($cmd in @('gh','git','node','py','vercel')) {
    if (!(Get-Command $cmd -ErrorAction SilentlyContinue)) { throw "Missing CLI: $cmd" }
}
$base = $null
foreach ($candidate in (Get-ChildItem $HOME -Directory -Filter 'AgentGuard-Preference-Stage-*' | Sort-Object LastWriteTime -Descending)) {
    $valid = $true
    foreach ($item in $manifest) {
        $src = Join-Path $candidate.FullName $item.path
        if (!(Test-Path -LiteralPath $src -PathType Leaf) -or (Get-FileHash -LiteralPath $src -Algorithm SHA1).Hash.ToLowerInvariant() -ne $item.sha1) { $valid = $false; break }
    }
    if ($valid) { $base = $candidate.FullName; break }
}
if (!$base) { throw 'No exact matching production source. Nothing deployed.' }
New-Item -ItemType Directory -Path $work | Out-Null
foreach ($item in $manifest) {
    $dest = Join-Path $work $item.path
    [IO.Directory]::CreateDirectory((Split-Path -Parent $dest)) | Out-Null
    [IO.File]::Copy((Join-Path $base $item.path),$dest,$false)
    if ((Get-FileHash -LiteralPath $dest -Algorithm SHA1).Hash.ToLowerInvariant() -ne $item.sha1) { throw 'Copy integrity failure' }
}
Write-Host "PASS: Exact $($manifest.Count)-file production baseline"
foreach ($patch in $patches) {
    $dest = Join-Path $work $patch.path
    $data = gh api "repos/$repo/contents/$($patch.path)?ref=$rev" --jq '.content'
    if ($LASTEXITCODE -ne 0 -or !$data) { throw "GitHub fetch failed: $($patch.path)" }
    [IO.File]::WriteAllBytes($dest,[Convert]::FromBase64String(($data -join '')))
    $hash = git hash-object --no-filters -- "$dest"
    if ($LASTEXITCODE -ne 0 -or $hash -ne $patch.blob) { throw "Patch integrity failed: $($patch.path)" }
}
Write-Host 'PASS: Four reviewed source patches match pinned Git blobs'
$test = @'
import ast, pathlib, sys
from types import SimpleNamespace
path = pathlib.Path(sys.argv[1])
tree = ast.parse(path.read_text(encoding="utf-8"))
node = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "account_status")
node.decorator_list = []
node.args.defaults = []
class HTTPException(Exception):
    def __init__(self, code, detail=""):
        self.status_code = code
        self.detail = detail
def verify(token):
    if token != "fixture":
        raise HTTPException(401)
    return "fixture-uid"
def check(uid):
    assert uid == "fixture-uid"
    if mode == 200:
        return True
    raise HTTPException(mode)
def response(payload, headers):
    assert headers["Cache-Control"] == "no-store"
    return payload
env = dict(security=SimpleNamespace(verify_user=verify,require_admin=check),HTTPException=HTTPException,JSONResponse=response)
exec(compile(ast.Module(body=[node],type_ignores=[]),str(path),"exec"),env)
for mode, expected in ((200,True),(403,False),(503,None)):
    result = env["account_status"]("fixture",False)
    assert result["administrator"] is expected and result["daily_limit"] == 10 and result["authenticated"] is True
try:
    env["account_status"]("",False)
except HTTPException as exc:
    assert exc.status_code == 401
else:
    raise AssertionError("Anonymous request should fail")
print("PASS: Verified admin, normal user, unavailable role, anonymous rejection; quota unchanged")
'@
$temp = Join-Path $env:TEMP ('AgentGuard-Admin-Test-' + [Guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($temp) | Out-Null
$testPath = Join-Path $temp 'test.py'
[IO.File]::WriteAllText($testPath,$test,(New-Object Text.UTF8Encoding($false)))
Run-Checked py @('-3',$testPath,(Join-Path $work 'demo/backend/api/account_integration.py'))
foreach ($name in @('auth.bundle.js','auth.entry.js')) {
    $target = Join-Path $temp ($name + '.mjs')
    [IO.File]::Copy((Join-Path $work ('demo/frontend/'+$name)),$target,$false)
    Run-Checked node @('--check',$target)
}
$homePath = Join-Path $work 'demo/frontend/index.html'
$html = [IO.File]::ReadAllText($homePath)
$matches = [regex]::Matches($html,'<script>([\s\S]*?)</script>')
if ($matches.Count -ne 1) { throw 'Unexpected homepage script count' }
$homeJs = Join-Path $temp 'home.mjs'
[IO.File]::WriteAllText($homeJs,$matches[0].Groups[1].Value,(New-Object Text.UTF8Encoding($false)))
Run-Checked node @('--check',$homeJs)
Write-Host 'PASS: Frontend JavaScript syntax'
$link = Join-Path $work '.vercel'
[IO.Directory]::CreateDirectory($link) | Out-Null
$json = @{projectId='prj_5Q6vfGEcROpVvX6FKWl4dJFfj5sb';orgId='team_GsLA9WJPEsqWcbIrEv6vjsUE';projectName='agentguard-ai-public-beta'} | ConvertTo-Json -Compress
[IO.File]::WriteAllText((Join-Path $link 'project.json'),$json,(New-Object Text.UTF8Encoding($false)))
$result = & vercel deploy --prod --skip-domain --cwd "$work" --scope singhraunit2807 --yes
if ($LASTEXITCODE -ne 0) { throw 'Staging failed; no promotion' }
$url = ($result | Select-Object -Last 1).ToString().Trim()
if ($url -notmatch '^https://[a-zA-Z0-9-]+\.vercel\.app$') { throw 'Unexpected staged URL; no promotion' }
Write-Host "STAGED URL: $url"
Run-Checked vercel @('inspect',$url,'--wait','--scope','singhraunit2807')
Write-Host 'STAGED ONLY: Production domain not promoted. Send staged URL for independent verification.'
Write-Host "Stage source: $work"
