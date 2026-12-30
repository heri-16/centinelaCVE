# Política de seguridad

## Versiones con soporte

Solo recibe correcciones la última versión publicada.

## Cómo avisar de un fallo de seguridad

No abras un issue público. Usa el aviso privado de GitHub: pestaña **Security** del repositorio y botón **Report a vulnerability**.

Incluye:

- la versión de CentinelaCVE y tu distribución;
- los pasos para reproducirlo;
- qué podría conseguir un atacante.

Quita antes los datos privados: nombres de equipos, inventario, tokens o claves.

Intentaremos responder en 7 días y acordar contigo cuándo publicarlo. Te mencionaremos en la corrección si quieres.

## Qué nos interesa más

- Un veredicto **NO AFECTADO** para una versión que sí es vulnerable.
- Que el inventario, una clave o una pregunta salgan del equipo sin permiso.
- Que datos descargados o importados (feeds, SBOM, CSV, RSS) ejecuten código, escriban fuera de su sitio o agoten la memoria.
- Que el texto de un aviso o la respuesta de una IA cambien un veredicto.

Un dato equivocado en la fuente original (CVE, Ubuntu, Debian, Red Hat, OSV) hay que comunicarlo a esa fuente. Si dudas de quién es el error, abre un issue de «Veredicto incorrecto».
