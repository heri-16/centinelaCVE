#!/usr/bin/env bash
# Builds the .deb and the AppImage for x86-64 into artifacts/. Does not need root.
set -euo pipefail
cd "$(dirname "$0")/.."

export AVALONIA_TELEMETRY_OPTOUT=1 DOTNET_CLI_TELEMETRY_OPTOUT=1
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)
export SOURCE_DATE_EPOCH
version=$(sed -n 's|.*<Version>\(.*\)</Version>.*|\1|p' Directory.Build.props)
maintainer=${DEB_MAINTAINER:-heri-16 <319503190+heri-16@users.noreply.github.com>}
rm -rf artifacts
work=artifacts/work
app=$work/root/usr/lib/centinelacve
doc=$work/root/usr/share/doc/centinelacve
mkdir -p "$app" "$doc" "$work/root/usr/bin" "$work/root/usr/share/applications"

dotnet publish src/CentinelaCVE.Desktop -c Release -r linux-x64 --self-contained -p:DebugType=none -o "$app"
[ -x "$app/CentinelaCVE" ] && [ -x "$app/CentinelaCVE.Agent" ]
ln -s ../lib/centinelacve/CentinelaCVE "$work/root/usr/bin/centinelacve"
install -m 644 packaging/centinelacve.desktop "$work/root/usr/share/applications/"
for icon in packaging/icons/*.png; do
  size=$(basename "$icon" .png)
  install -Dm 644 "$icon" "$work/root/usr/share/icons/hicolor/${size}x$size/apps/centinelacve.png"
done
install -Dm 644 packaging/centinelacve.svg "$work/root/usr/share/icons/hicolor/scalable/apps/centinelacve.svg"

nuget=$(dotnet nuget locals global-packages --list | sed 's/^global-packages: //')
runtime=$(sed -n 's|.*"runtimepack.Microsoft.NETCore.App.Runtime.linux-x64/\([^"]*\)".*|\1|p' "$app/CentinelaCVE.deps.json" | head -1)
python3 packaging/notices.py "$app/CentinelaCVE.deps.json" "$nuget" "$nuget/microsoft.netcore.app.runtime.linux-x64/$runtime" packaging/OFL-1.1.txt > "$doc/THIRD-PARTY-NOTICES.txt"
install -m 644 packaging/Apache-2.0.txt "$doc/"
install -m 644 LICENSE "$doc/copyright"
chmod -R u=rwX,go=rX "$work/root"
find "$app" -name '*.dll' -exec chmod 644 {} +

# .deb
cp -a "$work/root" "$work/deb"
mkdir "$work/deb/DEBIAN"
cat > "$work/deb/DEBIAN/control" <<EOF
Package: centinelacve
Version: $version
Architecture: amd64
Maintainer: $maintainer
Installed-Size: $(du -sk "$work/root" | cut -f1)
Section: admin
Priority: optional
Depends: libc6 (>= 2.28), libgcc-s1, libstdc++6, zlib1g, libssl3t64 | libssl3 | libssl1.1, ca-certificates, libfontconfig1, libx11-6, libice6, libsm6, libxcursor1, libxext6, libxi6, libxrandr2
Recommends: gnome-keyring | kwalletmanager | keepassxc, notification-daemon, xdg-utils
Description: inteligencia de vulnerabilidades para tu equipo
 Consulta vulnerabilidades (CVE) con una base local y comprueba si los
 paquetes instalados están afectados, según los avisos de cada distribución.
 .
 Funciona sin internet, no usa telemetría y no necesita root.
EOF
find "$work/deb" -exec touch -hd "@$SOURCE_DATE_EPOCH" {} +
dpkg-deb --root-owner-group -Zxz --build "$work/deb" "artifacts/centinelacve_${version}_amd64.deb"

# AppImage. Both tools are pinned by hash and take their final name only after the check.
tools=${XDG_CACHE_HOME:-$HOME/.cache}/centinelacve-build
mkdir -p "$tools"
fetch() { # <name> <url> <sha256>
  [ -f "$tools/$3" ] && return
  curl -fsSL --retry 3 -o "$work/$1" "$2"
  echo "$3  $work/$1" | sha256sum -c --quiet
  chmod +x "$work/$1"
  mv "$work/$1" "$tools/$3"
}
tool=ed4ce84f0d9caff66f50bcca6ff6f35aae54ce8135408b3fa33abfc3cb384eb0
stub=2fca8b443c92510f1483a883f60061ad09b46b978b2631c807cd873a47ec260d
fetch appimagetool https://github.com/AppImage/appimagetool/releases/download/1.9.1/appimagetool-x86_64.AppImage $tool
fetch runtime https://github.com/AppImage/type2-runtime/releases/download/20251108/runtime-x86_64 $stub
cp -a "$work/root" "$work/AppDir"
ln -s usr/bin/centinelacve "$work/AppDir/AppRun"
cp packaging/centinelacve.desktop packaging/centinelacve.svg "$work/AppDir/"
ln -s centinelacve.svg "$work/AppDir/.DirIcon"
ARCH=x86_64 "$tools/$tool" --appimage-extract-and-run --no-appstream --runtime-file "$tools/$stub" "$work/AppDir" "artifacts/CentinelaCVE-$version-x86_64.AppImage"

rm -rf artifacts/work
(cd artifacts && sha256sum -- *.deb *.AppImage > SHA256SUMS)
ls -lh artifacts
