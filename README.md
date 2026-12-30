# CentinelaCVE

Aplicación de escritorio, defensiva y de código abierto, para consultar vulnerabilidades (CVE) en tu propio equipo.
Funciona sin internet con una base local, no usa telemetría y no necesita root.

**Estado:** en desarrollo. Fase 3 de 6: base local, Panel, Buscador, Detalle, «¿Soy vulnerable?» e Inventario.

## ¿Soy vulnerable?

Escribe dónde está instalado el paquete, su nombre y su versión. El resultado es uno de tres:

- **VULNERABLE**: la versión es anterior a la corregida, o la distribución confirma el fallo y aún no hay corrección.
- **NO AFECTADO**: la fuente lo declara o la versión ya incluye la corrección.
- **SIN DATOS SUFICIENTES**: falta información. No significa que sea seguro.

Las versiones se comparan con las reglas de cada ecosistema (dpkg, rpm, semver, PEP 440) y con los avisos de la propia distribución, que a menudo corrige un fallo sin cambiar el número de versión original.

Plataformas: Ubuntu 20.04 a 26.04 LTS, Debian 12 y 13, Kali, RHEL 8 a 10, PyPI, npm, Maven, NuGet, Go, crates.io, Packagist y RubyGems. Solo se descargan los datos de las que elijas.

Límites conocidos:

- Kali no publica avisos propios. Se usan los de Debian forky, y solo con paquetes que Kali no modifica.
- Ubuntu y Red Hat no publican todo en sus datos por lotes. «Consultar en línea» pide la ficha de un CVE y solo envía su número.

## Inventario

«Escanear este equipo» lee el sistema y los paquetes instalados (dpkg o rpm) y los compara con la base local. No necesita root ni envía datos.
También puedes añadir equipos a mano o importar:

- **SBOM** CycloneDX, en JSON o XML.
- **CSV** separado por comas o punto y coma. Las columnas `equipo` y `paquete` son obligatorias:

```
empresa;equipo;sistema;paquete;version
Taller Norte;srv-app-01;Ubuntu 22.04;openssh-server;1:8.9p1-3ubuntu0.10
Taller Norte;srv-app-01;Maven;org.apache.logging.log4j:log4j-core;2.17.1
```

Un paquete «sin avisos publicados» no aparece en los datos de su distribución. No demuestra que sea seguro.

## Desarrollo

Requiere el SDK de .NET 10.

```
dotnet run --project src/CentinelaCVE.Desktop
dotnet test
```

La primera sincronización descarga unos 750 MB. La base local ocupa alrededor de 1 GB.
Los datos se guardan en `~/.local/share/CentinelaCVE`.

## Datos y atribuciones

| Fuente | Condiciones |
|---|---|
| [CVE List V5](https://github.com/CVEProject/cvelistV5) | Términos de uso del programa CVE. CVE® es una marca de The MITRE Corporation |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | CC0 1.0. Su uso no implica respaldo de CISA |
| [EPSS](https://www.first.org/epss/) | Uso libre con atribución a FIRST |
| [Exploit-DB](https://www.exploit-db.com/) | Índice bajo GPL-2.0. No se descargan exploits |
| [Avisos de Ubuntu](https://ubuntu.com/security/cves) | CC BY-SA 4.0, Canonical |
| [Debian Security Tracker](https://security-tracker.debian.org/) | Datos públicos del proyecto Debian |
| [Red Hat Security Data](https://access.redhat.com/security/data) | CC BY 4.0, Red Hat |
| [OSV.dev](https://osv.dev/) y [GitHub Advisories](https://github.com/advisories) | CC BY 4.0. Cada base incluida en OSV conserva su licencia |

La aplicación obtiene los datos de su origen y no los redistribuye.

## Licencia

[GPL-3.0](LICENSE) o posterior.
