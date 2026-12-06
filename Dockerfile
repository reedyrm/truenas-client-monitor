FROM python:3.15-slim

RUN apt-get update \
    && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends conntrack iproute2 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /srv
COPY requirements.txt .
# pip is only needed to install the app. Removing it afterwards drops its bundled copies of
# urllib3, msgpack and setuptools, which security scanners flag and the app never uses.
RUN pip install --no-cache-dir -r requirements.txt     && pip uninstall -y pip     && rm -rf /usr/local/lib/python3*/ensurepip
COPY app ./app

ARG APP_VERSION=dev
ENV APP_VERSION=${APP_VERSION} \
    PYTHONUNBUFFERED=1 \
    DB_PATH=/data/monitor.db \
    PORT=8095
VOLUME /data
EXPOSE 8095

HEALTHCHECK --interval=60s --timeout=5s \
    CMD python -c "import os,urllib.request; urllib.request.urlopen('http://127.0.0.1:%s/healthz' % os.environ.get('PORT', '8095'), timeout=3)" || exit 1

CMD ["sh", "-c", "exec uvicorn app.main:app --host 0.0.0.0 --port ${PORT} --no-access-log"]
