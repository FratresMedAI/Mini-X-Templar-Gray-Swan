# Build from repository root: docker build -f safeguards_adapter/Dockerfile -t darkspace-safeguards .
FROM python:3.11-slim

WORKDIR /app

RUN useradd --create-home --shell /bin/bash --uid 65532 appuser

COPY safeguards_adapter/requirements.txt /app/safeguards_adapter/requirements.txt
RUN pip install --no-cache-dir -r /app/safeguards_adapter/requirements.txt

COPY safeguards_adapter /app/safeguards_adapter

ENV PYTHONPATH=/app
ENV PYTHONUNBUFFERED=1
ENV SAFEGUARDS_BLOCK_THRESHOLD=5.5

USER appuser
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health')"

CMD ["python", "-m", "uvicorn", "safeguards_adapter.api:app", "--host", "0.0.0.0", "--port", "8080"]
