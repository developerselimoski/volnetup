FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TZ=Europe/Istanbul

WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends iputils-ping snmp \
    && rm -rf /var/lib/apt/lists/*
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app/ .
RUN useradd -u 10001 -r -s /usr/sbin/nologin vmmon
USER vmmon

CMD ["sh", "-c", "python init_db.py && exec gunicorn -b 0.0.0.0:8443 --certfile /certs/vmmon.crt --keyfile /certs/vmmon.key -w 2 --threads 8 --timeout 120 --access-logfile - web:app"]
