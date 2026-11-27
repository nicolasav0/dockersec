# Ejemplo de Dockerfile con malas prácticas y fallos de seguridad
FROM ubuntu:latest

ENV DB_PASSWORD="superSecretPassword12345!"
ENV API_TOKEN=9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08

WORKDIR /app
COPY . .

RUN apt-get update && \
    apt-get install -y curl python3

EXPOSE 22 8080
CMD ["python3", "app.py"]