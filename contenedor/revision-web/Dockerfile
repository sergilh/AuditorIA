FROM python:3.13-slim
RUN groupadd --system --gid 10001 revisor && useradd --system --uid 10001 --gid revisor --no-create-home --shell /usr/sbin/nologin revisor
WORKDIR /app
# Las ruedas se descargan en el host (preparar.sh) y se instalan sin red.
COPY wheels /tmp/wheels
RUN pip install --no-cache-dir --no-index --find-links /tmp/wheels auditoria \
 && rm -rf /tmp/wheels
USER 10001:10001
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HTTP_PROXY=http://proxy:3128 HTTPS_PROXY=http://proxy:3128 NO_PROXY=localhost,127.0.0.1
ENTRYPOINT ["python", "-I", "-m", "auditoria.seguridad_web.trabajador"]
