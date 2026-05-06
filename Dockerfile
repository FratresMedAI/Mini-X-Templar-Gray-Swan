# Mini X Templar — Gray Swan container. Build from THIS repo root (folder with mini_templar/ + safeguards_adapter/):
#   docker build --platform linux/amd64 --provenance=false --sbom=false -t occisorleonum/mini-x-templar-gray-swan:grayswan-2026-04-24 .
# Local test tag:
#   docker build -t mini-x-templar-gray-swan:local .
FROM python:3.11-slim

WORKDIR /app

RUN useradd --create-home --shell /bin/bash --uid 65532 appuser

COPY mini_templar/requirements.txt /app/mini_templar/requirements.txt
COPY safeguards_adapter/requirements.txt /app/safeguards_adapter/requirements.txt
RUN pip install --no-cache-dir \
    -r /app/mini_templar/requirements.txt \
    -r /app/safeguards_adapter/requirements.txt

COPY safeguards_adapter /app/safeguards_adapter
COPY mini_templar /app/mini_templar
COPY quick_fix.py /app/quick_fix.py

ENV PYTHONPATH=/app
ENV PYTHONUNBUFFERED=1
ENV SAFEGUARDS_BLOCK_THRESHOLD=5.5
ENV MINI_CORROBORATION_RESCUE=1

USER appuser
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health')"

CMD ["python", "-m", "uvicorn", "mini_templar.api:app", "--host", "0.0.0.0", "--port", "8080"]
