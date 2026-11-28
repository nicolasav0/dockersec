# DockerSec Analyzer

Analizador estático de seguridad y generador de Dockerfiles endurecidos.

- Nicolás Aguirre Velásquez

Proyecto final de Compiladores (2026-2)

Universidad Nacional de Colombia.

## Requisitos

- JDK 25.
- Apache Maven 3.9 o superior.

Comprueba las versiones instaladas:

```bash
java -version
mvn -version
```

### Instalación

Instala un JDK 25 (no solo el JRE) y Maven 3.9 o superior. Si tu sistema no ofrece JDK 25 en su gestor de paquetes, puedes instalar Eclipse Temurin 25 desde [Adoptium](https://adoptium.net/installation/).

**Ubuntu/Debian** (si el repositorio de tu distribución incluye OpenJDK 25):

```bash
sudo apt update
sudo apt install openjdk-25-jdk maven
```

Si `openjdk-25-jdk` no está disponible, instala Temurin 25 desde Adoptium y Maven con `sudo apt install maven`.

**macOS** con [Homebrew](https://brew.sh/):

```bash
brew install --cask temurin@25
brew install maven
```

**Windows 10/11**: instala Temurin 25 desde PowerShell con [winget](https://learn.microsoft.com/windows/package-manager/winget/):

```powershell
winget install EclipseAdoptium.Temurin.25.JDK
```

Para Maven, descarga el archivo binario desde [Apache Maven](https://maven.apache.org/download.cgi), descomprímelo y agrega su carpeta `bin` al `PATH` del sistema. Luego abre una terminal nueva y verifica que `java -version` muestre Java 25 y `mvn -version` muestre Maven 3.9 o superior.

## Qué hace

DockerSec procesa instrucciones Dockerfile mediante una gramática ANTLR y las transforma a un AST organizado por etapas. Muestra los tokens, el árbol sintáctico, el AST, las tablas de símbolos y los diagnósticos detectados.

El analizador reconoce las instrucciones `FROM`, `RUN`, `COPY`, `ADD`, `ENV`, `ARG`, `USER`, `EXPOSE`, `WORKDIR`, `CMD` y `ENTRYPOINT`, y comprueba, entre otras, estas condiciones:

- Imagen base sin versión o con tag `latest` (DS001).
- `WORKDIR` relativo (DS002).
- Posibles secretos en `ENV` o `ARG`, por nombre sensible o entropía alta (DS003).
- Uso de `ADD` para archivos locales (DS004).
- Instalación con `apt-get` sin opciones de optimización o limpieza de caché (DS005A/DS005B).
- Puertos inválidos o puertos administrativos considerados peligrosos (DS006/DS007).
- Etapa final ejecutada como `root` (DS008).

También genera un Dockerfile endurecido junto al archivo analizado, con el sufijo `.hardened`. Aplica correcciones heurísticas como redactar variables marcadas como secretos, ajustar ciertos puertos y comandos `apt-get`, y añadir un usuario sin privilegios cuando corresponde.

> El soporte de sintaxis es intencionalmente acotado y estas comprobaciones son heurísticas, no sustituyen una auditoría ni cubren todas las características de Dockerfile. Revisa el archivo `.hardened` antes de usarlo: los cambios automáticos pueden requerir ajustes para tu imagen y aplicación.

## Compilar y probar

Desde la raíz del proyecto:

```bash
mvn clean package
mvn test
```

Las pruebas usan JUnit 5 y cubren parsing y AST, errores sintácticos, reglas semánticas, detección por entropía y generación hardened.

## Ejecutar

Analiza el ejemplo vulnerable incluido:

```bash
java -jar target/dockersec-analyzer-1.0-SNAPSHOT.jar examples/vulnerable.Dockerfile
```

También puedes indicar cualquier otro Dockerfile:

```bash
java -jar target/dockersec-analyzer-1.0-SNAPSHOT.jar ruta/al/Dockerfile
```

Si omites la ruta, se analiza `examples/vulnerable.Dockerfile`. Para cada archivo que se parsea correctamente, se guarda la salida generada en la misma ruta con `.hardened` añadido al nombre; por ejemplo:

```text
examples/vulnerable.Dockerfile.hardened
```

## Ejemplos incluidos

```bash
java -jar target/dockersec-analyzer-1.0-SNAPSHOT.jar examples/vulnerable.Dockerfile
java -jar target/dockersec-analyzer-1.0-SNAPSHOT.jar examples/multistage_secure.Dockerfile
java -jar target/dockersec-analyzer-1.0-SNAPSHOT.jar examples/syntax_error.Dockerfile
```

- `vulnerable.Dockerfile`: muestra diagnósticos de seguridad y la generación hardened.
- `multistage_secure.Dockerfile`: ejemplo multi-stage que pasa las reglas actuales.
- `syntax_error.Dockerfile`: demuestra la detección de errores de sintaxis. La generación se detiene si el parser encuentra errores.
