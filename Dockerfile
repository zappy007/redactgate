# RedactGate image. One process per container; Nginx + 2 containers give the redundancy.
FROM python:3.14-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    FASTEMBED_CACHE_PATH=/models

# A normal user, not root: if the app were ever broken into, it would have fewer rights.
RUN useradd --system --uid 10001 --home-dir /app app

WORKDIR /app

# Dependencies first: this layer is cached until requirements.txt changes.
COPY requirements.txt .
RUN pip install -r requirements.txt

# Bake the embedding model into the image, then prove it loads with NO network.
# (Otherwise every new container would download 67 MB at start-up, and a rolling update would depend on Hugging Face.)
RUN python -c "from fastembed import TextEmbedding; TextEmbedding('BAAI/bge-small-en-v1.5')" \
 && chown -R app:app /models \
 && HF_HUB_OFFLINE=1 python -c "from fastembed import TextEmbedding; TextEmbedding('BAAI/bge-small-en-v1.5')"
ENV HF_HUB_OFFLINE=1

COPY app app
COPY firewall firewall

USER app
EXPOSE 8000

# On SIGTERM (docker stop) uvicorn finishes requests already in progress, for up to 25 s, then exits.
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--timeout-graceful-shutdown", "25"]
