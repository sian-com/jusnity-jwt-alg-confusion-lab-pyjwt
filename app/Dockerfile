FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN groupadd -r appuser && useradd -r -g appuser -s /sbin/nologin appuser

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY labsig.py main.py policy.json ./
COPY data/ ./data/
# 記録用のディレクトリ（アプリの利用者が書ける）
RUN mkdir -p /app/logs && chown -R appuser:appuser /app/logs && chmod 0750 /app/logs

USER appuser
EXPOSE 8000
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
