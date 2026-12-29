# syntax=docker/dockerfile:1

FROM python:3.12-slim AS sdk
WORKDIR /app
COPY deploy/kit.py deploy/
COPY approval_kit/ approval_kit/
RUN python -IB deploy/kit.py

FROM python:3.12-slim AS policy
WORKDIR /app
RUN apt-get update \
    && apt-get install -y --no-install-recommends libseccomp2 \
    && rm -rf /var/lib/apt/lists/*
COPY deploy/requirements-filter.txt deploy/
RUN python -m pip install --no-cache-dir --disable-pip-version-check --only-binary=:all: --require-hashes \
    -r deploy/requirements-filter.txt
COPY deploy/compile_policy.py deploy/
COPY guard/__init__.py guard/native_reader.py guard/
RUN python -m deploy.compile_policy && chmod 0644 /app/dist/allow.bpf

FROM python:3.12-slim AS reader-deps
WORKDIR /app
COPY converter/reader.lock converter/
RUN python -m pip install --no-cache-dir --no-compile --disable-pip-version-check --only-binary=:all: --require-hashes \
    --target /opt/reader-packages -r converter/reader.lock \
    && rm -rf /opt/reader-packages/bin \
    && find /opt/reader-packages -name '*.pth' -exec sh -c 'echo "Unexpected .pth file: $1" >&2; exit 1' _ {} \; \
    && chmod -R a+rX /opt/reader-packages

FROM python:3.12-slim AS model
ARG HORIZON_MODEL_URL=https://huggingface.co/Horizon-Labs/prompt-injection-guard-small/resolve/e06f9626dc214338093993e1ac7a6bc687b1a555
WORKDIR /app
COPY guard/__init__.py guard/horizon.py guard/
COPY deploy/fetch_horizon.py deploy/HORIZON-LICENSE-APACHE-2.0.txt deploy/
RUN python -IB deploy/fetch_horizon.py --base-url "$HORIZON_MODEL_URL" --output /app/models/horizon

FROM python:3.12-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    MAIL_BIND=0.0.0.0 \
    MAIL_PORT=8080 \
    MAIL_BACKEND=imap \
    MAIL_DETECTOR=embedded \
    MAIL_CONVERTER_PACKAGES=/opt/reader-packages \
    MAIL_CONVERTER_MODE=contained
WORKDIR /app
COPY requirements-local.txt requirements-horizon.txt ./
RUN python -m pip install --no-cache-dir --no-compile --disable-pip-version-check --only-binary=:all: \
    -r requirements-local.txt -r requirements-horizon.txt
COPY --from=sdk /app/approval_kit/ approval_kit/
COPY --from=reader-deps /opt/reader-packages/ /opt/reader-packages/
COPY --from=policy /app/dist/allow.bpf converter/allow.bpf
COPY guard/ guard/
COPY converter/__init__.py converter/extract.py converter/subprocess_reader.py converter/serve.py converter/isolate.sh converter/
COPY local_server.py LICENSE ./
USER 10001:10001
EXPOSE 8080
CMD ["python", "local_server.py"]

FROM base AS guard
COPY --from=model /app/models/horizon/ /app/models/horizon/
