# CentinelaCVE

Aplicación de escritorio, defensiva y de código abierto, para consultar vulnerabilidades (CVE) en tu propio equipo.
Funciona sin internet con una base local, no usa telemetría y no necesita root.

**Estado:** en desarrollo. Fase 1 de 6: base local, CVE List, KEV, EPSS, Exploit-DB (solo título y enlace), Buscador y Detalle.
Todavía no emite veredictos: que una búsqueda no devuelva resultados no significa que un producto sea seguro.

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

La aplicación obtiene los datos de su origen y no los redistribuye.

## Licencia

[GPL-3.0](LICENSE) o posterior.
