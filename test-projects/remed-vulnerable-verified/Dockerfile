FROM eclipse-temurin:21.0.5_11-jre-alpine
RUN adduser -D -u 10001 appuser
WORKDIR /app
COPY pom.xml /app/pom.xml
RUN chown -R appuser:appuser /app
USER appuser
EXPOSE 8080
CMD ["java", "-version"]
