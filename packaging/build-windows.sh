#!/usr/bin/env bash
# Builds the Windows installer and the .zip for x86-64 into artifacts/, from Linux. Needs makensis (package "nsis") and zip.
set -euo pipefail
cd "$(dirname "$0")/.."

export AVALONIA_TELEMETRY_OPTOUT=1 DOTNET_CLI_TELEMETRY_OPTOUT=1
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)
export SOURCE_DATE_EPOCH
version=$(sed -n 's|.*<Version>\(.*\)</Version>.*|\1|p' Directory.Build.props)
work=artifacts/work-windows
name=CentinelaCVE-$version-windows-x64
app=$work/$name
setup=artifacts/CentinelaCVE-$version-windows-x64-setup.exe
rm -rf "$work" "artifacts/$name.zip" "$setup"
mkdir -p "$app"

dotnet publish src/CentinelaCVE.Desktop -c Release -r win-x64 --self-contained -p:DebugType=none -o "$app"
# Debug symbols of the native libraries, and the console agent: on Windows the window program does its work.
rm -f "$app"/*.pdb "$app/CentinelaCVE.Agent.exe"
[ -f "$app/CentinelaCVE.exe" ] && [ -f "$app/CentinelaCVE.Agent.dll" ]

nuget=$(dotnet nuget locals global-packages --list | sed 's/^global-packages: //')
runtime=$(sed -n 's|.*"runtimepack.Microsoft.NETCore.App.Runtime.win-x64/\([^"]*\)".*|\1|p' "$app/CentinelaCVE.deps.json" | head -1)
python3 packaging/notices.py "$app/CentinelaCVE.deps.json" "$nuget" "$nuget/microsoft.netcore.app.runtime.win-x64/$runtime" packaging/OFL-1.1.txt > "$app/THIRD-PARTY-NOTICES.txt"
cp packaging/Apache-2.0.txt "$app/"
cp LICENSE "$app/LICENSE.txt"
find "$app" -exec touch -hd "@$SOURCE_DATE_EPOCH" {} +

(cd "$work" && zip -qrX "../$name.zip" "$name") &
zipping=$!
makensis -V2 -WX "-DVERSION=$version" "-DAPP=$PWD/$app" "-DOUT=$PWD/$setup" packaging/windows.nsi
wait $zipping

rm -rf "$work"
(cd artifacts && find . -maxdepth 1 -type f ! -name SHA256SUMS -printf '%f\n' | sort | xargs sha256sum -- > SHA256SUMS)
ls -lh artifacts
