# ADR 0002 — Repo público y genérico; el montaje de Juan, fuera del repo

- Estado: aceptada
- Fecha: 2026-12-16

## Contexto

keepsake nace para hacer las copias de seguridad del PC (Ubuntu) y el Mac de Juan, pero Juan
quiere que sea primero un proyecto **público**, útil para cualquiera y presentable en su
portfolio, y después ponerlo a funcionar para él. Una herramienta de copias de seguridad toca
justo lo más privado: qué carpetas hay, cómo se llaman los equipos, dónde se guarda todo y con
qué credenciales. Nada de eso puede acabar en un repo público, ni en el código, ni en los tests,
ni en el historial de git.

## Decisión

1. **Un solo repo, público desde el primer commit** (`juanmmm21/keepsake`). No hay repo privado de
   desarrollo ni promoción de historial: todo lo que se sube es publicable.
2. **La herramienta es genérica.** Almacenes estándar (carpeta local, SFTP, S3 compatible) sin
   nada específico de un proveedor; si un proveedor necesita un ajuste (estilo de ruta del bucket,
   región), es una opción de configuración documentada, no un caso especial en el código.
3. **Todo lo de Juan vive fuera del repo:**
   - configuración (`~/.config/keepsake/config.toml`) y exclusiones de cada equipo;
   - credenciales del almacén y frase del repositorio, en el llavero del sistema o en ficheros 0600;
   - el servicio de systemd del PC y el agente de launchd del Mac, generados por
     `keepsake schedule` con la configuración de ese equipo;
   - lo que hay que saber para retomarlo, en la nota `Proyectos/keepsake.md` de su vault.
4. **Ejemplos y pruebas con datos inventados**: `/home/alice`, `example-bucket`,
   `backup.example.com`; datos generados con semilla fija; S3 falso con MinIO en Docker.
5. **Guardia antes de subir.** La CI pública busca patrones genéricos que nunca deberían estar en
   el repo (rutas `/home/<usuario>` o `/Users/<usuario>` distintas de las de ejemplo, direcciones
   de Tailscale `100.64.0.0/10`, claves privadas, credenciales con forma de clave de acceso). Los
   términos concretos de Juan (nombres de sus equipos, su bucket) no se pueden escribir en una
   lista pública sin desvelarlos, así que van en un gancho `pre-push` local que lee la lista de
   `~/.config/keepsake-dev/denylist` (fuera del repo).
6. **La puesta en marcha para Juan es la última fase** de la hoja de ruta y no cambia el repo: si
   al montarla aparece algo que falta, se arregla en la herramienta de forma genérica.

## Consecuencias

- Los mensajes de commit, los ADR y las capturas del README también se escriben sin datos de Juan.
- Lo que solo sirve para el montaje de Juan (qué carpetas copiar, dónde, cada cuánto) se decide con
  él en la última fase y se apunta en su vault, no aquí.
