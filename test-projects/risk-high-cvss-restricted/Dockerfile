FROM maven:3.9-eclipse-temurin-21 AS build
WORKDIR /app
COPY pom.xml .
FROM eclipse-temurin:21-jre
RUN groupadd -r app && useradd -r -g app -u 1001 app
USER 1001
WORKDIR /app
EXPOSE 8080
CMD ["java", "-jar", "app.jar"]
