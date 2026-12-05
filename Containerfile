FROM docker.io/library/python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    ASSESSMENT_DB_URL=sqlite:////data/arbitrator.sqlite3

WORKDIR /opt/arbitrator
RUN groupadd --gid 10001 arbitrator \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin arbitrator \
    && install -d -o 10001 -g 10001 -m 0700 /data

COPY pyproject.toml constraints-release.txt ./
COPY app/ app/
COPY scripts/ scripts/
COPY sample_data/ sample_data/
RUN python -m pip install --constraint constraints-release.txt . \
    && python -m pip check

USER 10001:10001
EXPOSE 8001
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8001/health', timeout=3).close()"]
CMD ["python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8001", "--workers", "1", "--no-proxy-headers"]
