# DockerSec Analyzer

**Analizador Estático de Seguridad, Optimización y Transpilador para `Dockerfile`**  
Proyecto Final — Compiladores (2026-2)  
Universidad Nacional de Colombia

---

## Descripción del Proyecto

**DockerSec** es un compilador y analizador estático construido en **Java 25** y **ANTLR 4** que inspecciona archivos `Dockerfile` para detectar vulnerabilidades de seguridad y malas prácticas de construcción de imágenes antes de su despliegue.

El sistema implementa las fases clásicas de un compilador:
1. **Análisis Léxico (`DockerfileLexer`):** Tokenización de instrucciones (`FROM`, `RUN`, `COPY`, `ADD`, `ENV`, `ARG`, `USER`, `EXPOSE`, `WORKDIR`, `CMD`, `ENTRYPOINT`), flags, cadenas entrecomilladas y manejo de continuaciones de línea (`\`).
2. **Análisis Sintáctico (`DockerfileParser` & AST):** Construcción del árbol sintáctico y transformación hacia un Árbol de Sintaxis Abstracta (AST) tipado y estructurado por etapas (*multi-stage builds*).
3. **Análisis Semántico y Tabla de Símbolos:** Recorrido del AST rastreando el contexto acumulado de cada etapa (usuario activo, imagen base, puertos expuestos, variables de entorno y comandos de gestores de paquetes) para reportar errores y advertencias con severidad y número de línea.
4. **Extensión (Detección por Entropía y Generación de Código):**
   - **Detección de secretos por Entropía de Shannon:** Identificación de tokens, contraseñas o llaves API hardcodeadas en `ENV` y `ARG` mediante cálculo de entropía de información.
   - **Generación de `Dockerfile.hardened`:** Transpilación automática desde el AST corregido hacia un nuevo `Dockerfile` seguro y optimizado.

---

## Requisitos Previos

* **Java Development Kit (JDK):** Versión 25 (o superior).
* **Apache Maven:** Versión 3.9 o superior.

Verifica tus versiones instaladas:
```bash
java -version
mvn -version