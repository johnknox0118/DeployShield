FROM eclipse-temurin:21-jre-alpine
WORKDIR /app
RUN apk upgrade --no-cache \
    && addgroup -g 65532 -S deployshield && adduser -u 65532 -S deployshield -G deployshield \
    && mkdir -p /app/storage && chown -R deployshield:deployshield /app
COPY target/deployshield-backend-*.jar /app/app.jar
USER 65532:65532
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=5s --retries=5 CMD wget -qO- http://127.0.0.1:8080/actuator/health || exit 1
ENTRYPOINT ["java", "-XX:+UseContainerSupport", "-XX:MaxRAMPercentage=75.0", "-jar", "/app/app.jar"]
