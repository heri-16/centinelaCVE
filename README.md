# CentinelaCVE

Aplicación de escritorio, defensiva y de código abierto, para consultar vulnerabilidades (CVE) en tu propio equipo.
Funciona sin internet con una base local, no usa telemetría y no necesita root.

**Estado:** en desarrollo. Fase 5 de 6: base local, Panel, Buscador, Detalle, «¿Soy vulnerable?», Inventario, Alertas y noticias, Asistente y Ajustes.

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

## Alertas

Cada sincronización vuelve a leer los paquetes de este equipo, si ya lo escaneaste, y avisa de cada fallo nuevo una sola vez. Avisa de nuevo si pasa a estar explotado activamente (KEV).
La primera revisión completa de un equipo no genera alertas: es el punto de partida.

En Ajustes se elige:

- **Frecuencia** y gravedad mínima. La primera descarga siempre se inicia a mano.
- **Seguir avisando con la ventana cerrada**: registra un temporizador de systemd de tu usuario, sin root. Se retira al desmarcarlo.
- **Telegram y correo**: desactivados por defecto. Solo envían el CVE y su gravedad, salvo que permitas incluir equipos, paquetes y versiones. El correo exige conexión cifrada.
- **Clave de NVD**: opcional. NVD se consulta solo al pulsar su botón en el detalle de un CVE y no cambia ningún veredicto.

El token, la contraseña y la clave se guardan en el llavero del sistema (Secret Service). Si no hay llavero, no se guardan.

## Noticias

Titulares de los RSS o Atom que elijas, junto a las alertas. INCIBE-CERT y CISA vienen activadas; Ubuntu, Debian y Kali se activan con una casilla, y puedes añadir otras direcciones `https://`.
Solo se guardan el titular, la fecha y el enlace, que se abre en tu navegador. Las noticias no cambian ningún veredicto ni generan alertas.

## Asistente

Opcional y desactivado de fábrica. Interpreta una pregunta escrita con tus palabras y explica el resultado. **El veredicto sale siempre del motor**: si la explicación de la IA lo contradice, se descarta; si la IA falla, el veredicto se muestra igual.

| Proveedor | Qué sale de tu equipo |
|---|---|
| **Ollama** | Nada. Solo se aceptan direcciones de este equipo. Ollama se instala aparte |
| **Claude**, con tu propia clave | Lo que escribes, el veredicto y los datos públicos del CVE van a Anthropic, que cobra cada consulta a tu cuenta |

El inventario nunca se incluye. Con Claude Opus y Sonnet, si el modelo elegido rechaza una pregunta, Anthropic puede responderla con otro de sus modelos. Claude Opus 5.6, el modelo por defecto, exige que Anthropic conserve los datos 30 días.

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
| [NVD](https://nvd.nist.gov/) | Dominio público. This product uses the NVD API but is not endorsed or certified by the NVD |
| Noticias: [INCIBE-CERT](https://www.incibe.es/incibe-cert), [CISA](https://www.cisa.gov/), Ubuntu, Debian y Kali | Solo titulares y enlaces a la publicación original, que conserva sus derechos |

La aplicación obtiene los datos de su origen y no los redistribuye.

## Licencia

[GPL-3.0](LICENSE) o posterior.
