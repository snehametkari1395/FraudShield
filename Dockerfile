FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

COPY requirements.txt .
RUN pip install -r requirements.txt

COPY . .

# Run as an ordinary user; the data folders are mounted as volumes.
RUN useradd --create-home fraudshield \
    && mkdir -p /app/fraudshield-chroma /app/fraudshield-cache \
    && chown -R fraudshield /app
USER fraudshield

EXPOSE 8000 8501

CMD ["python", "-m", "uvicorn", "app.api.main:app", "--host", "0.0.0.0", "--port", "8000"]
