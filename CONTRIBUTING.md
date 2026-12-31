# Cómo contribuir

Gracias por ayudar. Al participar aceptas el [código de conducta](CODE_OF_CONDUCT.md). Los fallos de seguridad se comunican como explica [SECURITY.md](SECURITY.md), no en un issue.

## Preparar el entorno

Requiere Linux y el SDK de .NET 10.

```
dotnet run --project src/CentinelaCVE.Desktop
dotnet test
```

Las pruebas no usan internet: leen ejemplos reales recortados en `tests/CentinelaCVE.Infrastructure.Tests/Fixtures`.
Para no tocar tus datos mientras desarrollas, arranca con otra carpeta: `XDG_DATA_HOME=/tmp/prueba dotnet run --project src/CentinelaCVE.Desktop`.

## Organización

| Proyecto | Contenido |
|---|---|
| `CentinelaCVE.Core` | Versiones, plataformas y motor de veredictos. Sin red ni base de datos |
| `CentinelaCVE.Infrastructure` | Fuentes, base local, inventario, alertas, noticias y asistente |
| `CentinelaCVE.Desktop` | Interfaz con Avalonia (MVVM) |
| `CentinelaCVE.Agent` | Proceso corto que lanza systemd con la ventana cerrada. En Windows, el Programador de tareas abre `CentinelaCVE.exe --agent` |

## Reglas que no se negocian

- Las versiones se comparan con las reglas de su ecosistema, nunca como texto.
- Si faltan datos, el resultado es SIN DATOS SUFICIENTES. Nunca se da por seguro algo que no se sabe.
- Una distribución puede corregir un fallo sin cambiar el número de versión: sus avisos mandan sobre los del proyecto original.
- El veredicto sale del motor. Ni la IA, ni NVD ni las noticias lo cambian.
- El inventario no sale del equipo sin permiso, y no hay telemetría, tampoco al compilar.
- Todo dato externo se valida. Los secretos van al llavero.
- No se descargan ni ejecutan exploits, y nada requiere root.

## Estilo

- Código y comentarios en inglés. Documentación en español. Interfaz en español e inglés.
- Los textos van en `Strings.resx` (interfaz) y `Messages.resx` (notificaciones), en español, y en su `.en.resx`, en inglés. Un texto nuevo necesita los dos.
- Para añadir un idioma, traduce ambos archivos como `.<idioma>.resx` y añádelo en `Languages.cs` y en `SatelliteResourceLanguages` de `Directory.Build.props`.
- Los avisos del compilador son errores.

## Pull requests

1. Un cambio por pull request, con una prueba que falle sin él.
2. Si toca el motor o una comparación, añade un caso real y enlaza el aviso oficial.
3. Si cambia el esquema, crea la migración desde `src/CentinelaCVE.Infrastructure`:
   `dotnet ef migrations add Nombre -c UserContext -o Data/Migrations/User` (o `CatalogContext` y `Catalog`).
4. Una dependencia nueva debe ser compatible con GPL-3.0. Una fuente nueva debe permitir este uso y figurar en los dos README (español e inglés).

Tu contribución se publica bajo GPL-3.0 o posterior.

## Crear los paquetes

```
packaging/build.sh
packaging/build-windows.sh
```

El primero vacía `artifacts/` y deja el `.deb` y el AppImage; el segundo añade el instalador y el `.zip` de Windows, y necesita `nsis` y `zip`. Los dos escriben las sumas SHA-256. La primera vez descarga las herramientas de AppImage y comprueba su huella. `DEB_MAINTAINER="Nombre <correo>"` fija quién mantiene el `.deb`.

Para publicar una versión, cambia `<Version>` en `Directory.Build.props` y sube la etiqueta `v` más ese número. GitHub Actions prueba, empaqueta y deja un borrador de la versión.
