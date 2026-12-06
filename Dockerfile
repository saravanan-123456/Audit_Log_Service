FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONPATH=/app

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir \
    fastapi==0.165.2 \
    uvicorn[standard]==0.34.0 \
    pydantic==2.10.4 \
    pydantic-settings==2.7.1 \
    sqlalchemy==2.0.36 \
    alembic==1.14.0 \
    psycopg[binary]==3.2.3 \
    cryptography==51.0.1 \
    PyJWT==2.15.1 \
    bcrypt==4.2.1

COPY app ./app
COPY alembic ./alembic
COPY alembic.ini .
COPY scripts ./scripts

RUN addgroup --system appgroup && adduser --system --ingroup appgroup appuser
USER appuser

EXPOSE 8000

CMD ["sh", "-c", "alembic upgrade head && uvicorn app.main:app --host 0.0.0.0 --port 8000"]
