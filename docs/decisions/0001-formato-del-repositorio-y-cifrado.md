# ADR 0001 — Formato del repositorio, troceado por contenido y cifrado

- Estado: aceptada
- Fecha: 2026-12-16

## Contexto

keepsake guarda copias de seguridad de carpetas de un equipo (Linux o macOS) en un almacén que no
es de fiar: una carpeta en otro disco, un servidor por SFTP o un bucket S3 compatible de un
proveedor cualquiera. Lo que tiene que cumplir:

- **Confidencialidad e integridad frente al almacén.** El almacén no puede leer nada (ni
  contenido, ni nombres de fichero, ni tamaños exactos) y cualquier manipulación se tiene que
  detectar al leer.
- **Incremental y deduplicado.** La segunda copia de una carpeta de cientos de GB que cambia poco
  debe subir solo lo nuevo; un fichero movido o renombrado, o una línea añadida en medio de un
  fichero grande, no puede volver a subirlo entero.
- **Almacenes tontos.** S3 y SFTP solo saben listar, leer (con rango), escribir y borrar objetos
  enteros. No hay transacciones, ni renombrado atómico en S3, ni bloqueos fiables.
- **Nunca romper una copia existente**, ni con un corte a mitad de una copia, ni con una limpieza
  (prune) a la vez que otra copia.

Es un problema bien estudiado: restic, borg, kopia y rustic resuelven lo mismo con variaciones de
un mismo diseño (almacén de contenido direccionable por hash, paquetes, índices e instantáneas).
keepsake sigue ese diseño a propósito: lo que tiene miga no es inventar un formato, sino hacerlo
bien y demostrarlo con pruebas.

## Decisión

### Objetos y nombres

Todo lo que hay en el almacén es un objeto **inmutable** que se nombra por su contenido. Escribir
es siempre crear objetos nuevos y referenciarlos después; nada se sobrescribe. Estructura:

```text
config                 parámetros del repositorio (versión, id, troceado), cifrado con la clave maestra
keys/<id>              clave maestra cifrada con una frase (puede haber varias)
data/<xx>/<id>         paquetes de trozos (~16 MiB)
index/<id>             qué trozo está en qué paquete, con desplazamiento y longitud
snapshots/<id>         una instantánea: equipo, rutas, fecha, etiquetas y su árbol raíz
locks/<id>             bloqueos (ver «Concurrencia»)
deletions/<id>         borrados pendientes del prune: paquetes e índices marcados y cuándo
```

### Claves

- La **clave maestra** son 64 bytes aleatorios (`getrandom`): 32 para cifrar y 32 para el hash con
  clave de los ids. Nunca sale del equipo sin cifrar.
- Cada `keys/<id>` guarda la clave maestra cifrada con XChaCha20-Poly1305 bajo una clave derivada
  de una frase con **Argon2id** (parámetros guardados en el propio fichero, por defecto 64 MiB y
  3 pasadas). Así se puede tener una frase por equipo y cambiar o revocar una sin recifrar el
  repositorio.
- La frase se pide por terminal, se lee de un fichero con permisos 0600 o del llavero del sistema
  (`keyring`), nunca de un argumento de línea de órdenes.

### Troceado

- **FastCDC** (crate `fastcdc`, versión 2020) con tamaño medio de 1 MiB (mínimo 256 KiB, máximo
  8 MiB). Un trozo depende solo del contenido, así que insertar algo en medio de un fichero solo
  cambia los trozos de alrededor.
- La tabla gear se **siembra con una semilla derivada de la clave** (`with_level_and_seed`): sin
  ella, el almacén podría adivinar si un fichero conocido está en la copia por los tamaños de sus
  trozos. La semilla es de 64 bits, así que es una mitigación y no una garantía, igual que en
  restic con su polinomio aleatorio; el relleno de los paquetes completa la defensa.

### Trozos (blobs)

- **id = BLAKE3 con clave** (la mitad de hash de la clave maestra) sobre el texto en claro. Con
  clave, el id no deja comprobar desde fuera si un contenido conocido está en el repositorio.
- El trozo se **comprime con zstd** (nivel 3; si no gana nada, se guarda sin comprimir y se marca)
  y se **cifra con XChaCha20-Poly1305** con un nonce aleatorio de 24 bytes por trozo. El nonce de
  24 bytes hace despreciable la probabilidad de repetirlo, sin contador que guardar.
- Al leer, se descifra (lo que autentica) y se recalcula el id: si no coincide, es un error.

### Paquetes

- Los trozos se agrupan en **paquetes de ~16 MiB** para no hacer millones de peticiones a S3. Al
  final del paquete va su cabecera cifrada (lista de trozos con tipo, id, desplazamiento y
  longitud) y la longitud de la cabecera; el nombre del paquete es el hash de sus bytes.
- Dos tipos de trozo en paquetes distintos: **datos** y **árboles**. Así leer la estructura de una
  instantánea no obliga a bajar datos.
- Un paquete se sube entero y solo después se escribe el índice que lo referencia: si la copia se
  corta, quedan paquetes huérfanos (los recoge el prune), nunca referencias rotas.

### Árboles e instantáneas

- Cada directorio es un **trozo de árbol**: lista ordenada de entradas con nombre **en bytes**
  (sin normalizar Unicode), tipo (fichero, directorio, enlace simbólico), modo, propietario
  numérico, mtime, tamaño, destino del enlace y, para ficheros, la lista de ids de sus trozos de
  datos; para directorios, el id de su árbol. Se serializa con un formato determinista (CBOR
  canónico con `ciborium`), así que dos directorios iguales dan el mismo trozo y se deduplican.
- Una **instantánea** dice equipo, rutas de origen, fecha, etiquetas, árbol raíz y la versión de
  keepsake. Va cifrada con la clave maestra.
- Fuera de la v1: atributos extendidos, ACL, ficheros dispersos y enlaces duros (se guardan como
  ficheros normales y se informa).

### Índice y caché local

- Los `index/<id>` son ficheros cifrados con la lista de trozos de uno o varios paquetes. Al abrir
  el repositorio se cargan todos en memoria (un millón de trozos son unos 100 MB en disco
  repartidos en índices; en memoria se guarda solo id → paquete, desplazamiento, longitud).
- **Caché local por equipo** (fuera del almacén, en `~/.cache/keepsake/<id del repositorio>`):
  copia de los índices y, por fichero, `(ruta, tamaño, mtime, ctime, inodo) → ids de trozos` de la
  última instantánea. Un fichero que no ha cambiado no se vuelve a leer. Si la caché se pierde o no
  cuadra, se reconstruye leyendo; nunca es la fuente de verdad.

### Concurrencia y limpieza

- **Bloqueos como objetos** `locks/<id>` con equipo, proceso, hora y tipo: compartido (backup,
  restore, check) o exclusivo (prune). Se renuevan cada 5 minutos y uno sin renovar en 30 minutos
  se considera abandonado. En S3 no son atómicos: protegen de errores normales (dos `prune` a la
  vez, un `prune` mientras corre la copia diaria), no de un adversario.
- **Prune en dos tiempos.** Primero se marca: se calculan los paquetes que ya no usa ninguna
  instantánea y se escriben en un objeto de «pendientes de borrar» con la hora. Solo un prune
  posterior, pasado un margen (por defecto 24 h) y comprobando que siguen sin usarse, los borra. Así
  una copia que estaba subiendo a la vez y reutilizaba un trozo de esos paquetes no se queda con
  una referencia rota.
- Los paquetes con poco aprovechamiento se **reempaquetan**: se escriben paquetes nuevos con los
  trozos vivos y se borran los viejos con el mismo margen.

### Verificación

- `check` comprueba la estructura (índices, árboles, que todo lo referenciado existe) sin bajar
  datos, y con `--read-data[=porcentaje]` descifra y verifica los paquetes, todos o una muestra
  aleatoria.
- `restore --verify` y un simulacro de restauración (`drill`) que restaura una muestra a una
  carpeta temporal y la compara byte a byte, para usarlo de forma periódica.

## Alternativas descartadas

- **Usar restic o rustic tal cual.** Funcionan, pero no hay proyecto: el valor de keepsake está en
  construir y probar el formato. Su diseño sí se toma como referencia y se cita.
- **Copiar ficheros enteros (rsync, rclone crypt).** Sin deduplicación por trozos, un fichero
  grande con un cambio pequeño se sube entero, y no hay instantáneas baratas.
- **SHA-256 en vez de BLAKE3.** Igual de seguro, pero BLAKE3 es varias veces más rápido y trae el
  modo con clave de serie.
- **AES-256-GCM.** Su nonce de 12 bytes con nonces aleatorios limita cuántos trozos se pueden cifrar
  con una clave; XChaCha20-Poly1305 no tiene ese problema y es rápido sin AES por hardware.
- **Base de datos en el almacén** (SQLite subido al bucket). Rompe la regla de objetos inmutables y
  un corte a mitad la corrompe.

## Consecuencias

- El formato queda escrito en `docs/format.md` (en inglés) antes de la primera versión publicada, con
  un número de versión en `config`: cambiarlo después exige migración.
- Perder la frase **y** la clave maestra es perder las copias. Se documenta, y el comando `key
  export` permite guardar la clave maestra cifrada en papel o en otro sitio.
- Lo que hay que demostrar con pruebas: ida y vuelta byte a byte (propiedades), detección de
  cualquier byte cambiado, copias cortadas a mitad que no rompen nada y prune con copias a la vez.
