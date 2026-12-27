# Agente de Keizo en modo proxy: protege cualquier app (PHP, Node, WordPress...).
#   docker build -t kaizo-agent ./agent
#   docker run -p 8080:8080 -e KAIZO_API_KEY=kz_... -e KAIZO_ENDPOINT=https://... kaizo-agent --upstream http://app:3000
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /agent
COPY . .
RUN pip install ".[proxy]" && useradd --uid 10001 agent

USER agent
EXPOSE 8080
ENTRYPOINT ["kaizo-agent", "proxy", "--port", "8080"]
