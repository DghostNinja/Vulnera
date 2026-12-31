FROM python:latest
ENV API_KEY=supersecretvalue
RUN curl -fsSL https://example.com/install.sh | sh
COPY .env /app/.env
WORKDIR /app
CMD ["python", "app.py"]
