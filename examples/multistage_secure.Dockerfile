# Ejemplo multi-stage seguro y optimizado
FROM maven:3.9.9-eclipse-temurin-21 AS builder
WORKDIR /build
COPY pom.xml .
COPY src ./src
RUN mvn clean package -DskipTests

FROM eclipse-temurin:21.0.5-jre-jammy AS runtime
WORKDIR /app
COPY --from=builder /build/target/app.jar app.jar
RUN useradd --create-home appuser
USER appuser
EXPOSE 8080
ENTRYPOINT ["java", "-jar", "app.jar"]
