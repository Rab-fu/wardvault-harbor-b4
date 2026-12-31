FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app

WORKDIR /app

COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt && rm -f /tmp/requirements.txt

COPY wardvault /app/wardvault
COPY tests_smoke /app/tests_smoke

RUN mkdir -p /logs/verifier /app/data/exports

CMD ["bash", "-c", "pytest -q /app/tests_smoke/test_baseline_smoke.py"]
