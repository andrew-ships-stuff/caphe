param(
  [string]$BinDir = "",
  [string]$Tools = "actionlint"
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

if (-not $BinDir) {
  if ($env:CAPHE_TOOL_BIN) {
    $BinDir = $env:CAPHE_TOOL_BIN
  } elseif ($env:XDG_CACHE_HOME) {
    $BinDir = Join-Path $env:XDG_CACHE_HOME "caphe\bin"
  } else {
    $BinDir = Join-Path $HOME ".cache\caphe\bin"
  }
}

$arch = switch ([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()) {
  "X64" { "amd64" }
  "Arm64" { "arm64" }
  default { throw "No pinned Windows tool assets for this architecture" }
}

$assets = @{
  "actionlint/amd64" = @("rhysd/actionlint", "v1.7.8", "actionlint_1.7.8_windows_amd64.zip", "8cae2385eb69b93084ea2e6a4bce57233feb56ab16b3087bea25cbc0abadb0cc", "zip", "actionlint.exe")
  "actionlint/arm64" = @("rhysd/actionlint", "v1.7.8", "actionlint_1.7.8_windows_arm64.zip", "76cbb407e2de15df97969aae51d6fb46aaae9e73a48da06b1c3157cb9f2ee766", "zip", "actionlint.exe")
  "syft/amd64" = @("anchore/syft", "v1.57.1", "syft_1.57.1_windows_amd64.zip", "3a01fe865076bb548352195b77e88fa4649277861ea458efe165c3a810b6dcc7", "zip", "syft.exe")
  "syft/arm64" = @("anchore/syft", "v1.57.1", "syft_1.57.1_windows_arm64.zip", "8cdd580b5f7160d12b66c7c5191100a6cf792e130d8a28deeae5ea45e0030e00", "zip", "syft.exe")
  "grype/amd64" = @("anchore/grype", "v0.121.3", "grype_0.121.3_windows_amd64.zip", "3007a5afea25c60030a49d6c24d4e5abb6c94c0dbeed7ea303eb26df8e900c18", "zip", "grype.exe")
  "gitleaks/amd64" = @("gitleaks/gitleaks", "v8.30.1", "gitleaks_8.30.1_windows_x64.zip", "d29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e", "zip", "gitleaks.exe")
  "gitleaks/arm64" = @("gitleaks/gitleaks", "v8.30.1", "gitleaks_8.30.1_windows_arm64.zip", "b95f5e4f5c425cedca7ee203d9afd29597e692c4924a12ed42f970537c72cc0f", "zip", "gitleaks.exe")
  "opengrep/amd64" = @("opengrep/opengrep", "v2.2.0", "opengrep_windows_x86.zip", "2e48572b683226f2ee4aa76dfc00e58118499e133a595c8bd2dd86c7aeac940c", "zip", "opengrep.exe")
  "llama.cpp/amd64" = @("ggml-org/llama.cpp", "b12359", "llama-b12359-bin-win-cpu-x64.zip", "837c1655e87df3b66989f4be33a792a1399c785bf259038dc75c900096683e69", "llama", "llama-server.exe")
  "llama.cpp/arm64" = @("ggml-org/llama.cpp", "b12359", "llama-b12359-bin-win-cpu-arm64.zip", "d27564c754478d2832789dfcebfc5ace018e36a224c41d810b7cbc1ba8243ec0", "llama", "llama-server.exe")
  "zizmor/amd64" = @("zizmorcore/zizmor", "v1.33.1", "zizmor-x86_64-pc-windows-msvc.zip", "f02ebeedf651da468b4de19d31f0609050af74e11be41dc46d82e355cf44f68b", "zip", "zizmor.exe")
  "opa/amd64" = @("open-policy-agent/opa", "v1.23.3", "opa_windows_amd64.exe", "1e437b6baad831479e3a87a269095cfd2886c1e0c2fe50b017137e25beee650e", "direct", "opa.exe")
  "osv-scanner/amd64" = @("google/osv-scanner", "v2.8.1", "osv-scanner_windows_amd64.exe", "aa70d283726977941ff7a0f227601f763b359b68d81f24e8514e7fe7b90809af", "direct", "osv-scanner.exe")
  "osv-scanner/arm64" = @("google/osv-scanner", "v2.8.1", "osv-scanner_windows_arm64.exe", "b69ad6146847a06e01047dd1f67512745fd725289b67394235608943f6a087d9", "direct", "osv-scanner.exe")
  "kubescape/amd64" = @("kubescape/kubescape", "v4.0.23", "kubescape_4.0.23_windows_amd64.exe", "2abecddfe9b8ad46362a2e8e7509ef32289205f8919f19a932d12bf6ff505e36", "direct", "kubescape.exe")
  "kubescape/arm64" = @("kubescape/kubescape", "v4.0.23", "kubescape_4.0.23_windows_arm64.exe", "1f26cde8fdbadb4ed89b8ae38f40cb27305d77cf32efe06c3e4785c467d55060", "direct", "kubescape.exe")
}

$requested = @($Tools.Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Unique)
foreach ($tool in $requested) {
  if (-not $assets.ContainsKey("$tool/$arch")) {
    throw "No pinned Windows/$arch asset for $tool; install it separately or leave its optional scanner skipped"
  }
}

New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
$tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("caphe-tools-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $tempDir | Out-Null
try {
  foreach ($tool in $requested) {
    $asset = $assets["$tool/$arch"]
    $repo, $tag, $fileName, $digest, $kind, $binary = $asset
    $download = Join-Path $tempDir $fileName
    $url = "https://github.com/$repo/releases/download/$tag/$fileName"
    Invoke-WebRequest -Uri $url -OutFile $download
    $stream = [System.IO.File]::OpenRead($download)
    $hasher = [System.Security.Cryptography.SHA256]::Create()
    try {
      $actual = [System.BitConverter]::ToString($hasher.ComputeHash($stream)).Replace('-', '').ToLowerInvariant()
    } finally {
      $stream.Dispose()
      $hasher.Dispose()
    }
    if ($actual -ne $digest) { throw "SHA-256 mismatch for $fileName" }

    $source = $download
    if ($kind -ne "direct") {
      $extracted = Join-Path $tempDir ("extract-" + $tool)
      Expand-Archive -Path $download -DestinationPath $extracted
      $matches = @(Get-ChildItem -Path $extracted -Filter $binary -File -Recurse)
      if ($matches.Count -ne 1) { throw "Expected exactly one $binary in $fileName" }
      $source = $matches[0].FullName
    }

    if ($kind -eq "llama") {
      $destination = Join-Path $BinDir "llama.cpp-b12359"
      if (-not (Test-Path (Join-Path $destination "llama-server.exe"))) {
        if (Test-Path $destination) { Remove-Item -Recurse -Force $destination }
        New-Item -ItemType Directory -Path $destination | Out-Null
        Copy-Item -Path (Join-Path $extracted "*") -Destination $destination -Recurse -Force
      }
    } else {
      $destination = Join-Path $BinDir $binary
      Copy-Item -Path $source -Destination $destination -Force
      if ($tool -eq "opengrep") {
        foreach ($dependency in @("libgcc_s_seh-1.dll", "libgmp-10.dll", "libpcre2-8-0.dll", "libstdc++-6.dll", "libwinpthread-1.dll", "libzstd-1.dll")) {
          $dependencyMatches = @(Get-ChildItem -Path $extracted -Filter $dependency -File -Recurse)
          if ($dependencyMatches.Count -ne 1) { throw "Expected exactly one $dependency in $fileName" }
          Copy-Item -Path $dependencyMatches[0].FullName -Destination (Join-Path $BinDir $dependency) -Force
        }
        $version = (& $destination --version | Out-String).Trim()
        if ($LASTEXITCODE -ne 0 -or $version -ne "2.2.0") { throw "Installed Opengrep did not start at pinned version 2.2.0" }
      }
    }
    Write-Host "Installed $tool $tag to $destination"
  }
} finally {
  Remove-Item -Recurse -Force $tempDir -ErrorAction SilentlyContinue
}
