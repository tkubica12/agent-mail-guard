FROM python:3.12-slim AS sdk
WORKDIR /app
COPY deploy/kit.py deploy/
COPY approval_kit/ approval_kit/
RUN python -IB deploy/kit.py

FROM python:3.12-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 MAIL_BIND=0.0.0.0 MAIL_BACKEND=imap
WORKDIR /app
COPY requirements-local.txt .
RUN python -m pip install --no-cache-dir --only-binary=:all: -r requirements-local.txt
COPY --from=sdk /app/approval_kit/ approval_kit/
COPY guard/ guard/
COPY local_server.py .
USER 10001:10001
EXPOSE 8080
CMD ["python", "local_server.py"]

FROM base AS local-reader
USER root
RUN apt-get update && apt-get install -y --no-install-recommends util-linux mount libcap2-bin
COPY converter/ converter/
ENV MAIL_CONVERTER_PACKAGES=/opt/reader-packages
RUN python -m pip install --no-cache-dir --only-binary=:all: --target "$MAIL_CONVERTER_PACKAGES" -r converter/requirements.txt
USER 10001:10001

FROM base AS mcp
USER root
COPY requirements-mcp.txt requirements-horizon.txt .
RUN python -m pip install --no-cache-dir --only-binary=:all: \
        -r requirements-local.txt -r requirements-mcp.txt -r requirements-horizon.txt \
    && python -m pip check
COPY mcp_server.py .
USER 10001:10001
CMD ["python", "mcp_server.py"]

FROM base AS guard
