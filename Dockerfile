# Optional container packaging. The primary install is `uv tool install` (see README); this image runs the same
# hub. TLS is on (a local CA is created on first start in the /data volume) and login is required.
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PARRY_DATA_DIR=/data PARRY_CONFIG_DIR=/data/config \
    PYTHON_KEYRING_BACKEND=keyring.backends.null.Keyring
WORKDIR /src
COPY pyproject.toml README.md ./
COPY hub ./hub
COPY PARRYMATRIX.html assetmap-1.schema.json ./
COPY map/dist/map.html ./map/dist/map.html
RUN pip install --no-cache-dir . && useradd -r -u 10001 app && mkdir -p /data && chown -R app /data
USER app
EXPOSE 8443
VOLUME ["/data"]
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import ssl,urllib.request;urllib.request.urlopen('https://127.0.0.1:8443/api/health',timeout=4,context=ssl._create_unverified_context())"
# secrets come from the environment (.env via compose): there is no OS keychain in a container
CMD ["sh", "-c", "parry init --non-interactive && exec parry serve --container"]
