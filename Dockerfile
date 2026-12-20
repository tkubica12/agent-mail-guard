FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 MAIL_BIND=0.0.0.0 MAIL_BACKEND=imap
WORKDIR /app
COPY requirements-local.txt .
RUN python -m pip install --no-cache-dir --only-binary=:all: -r requirements-local.txt
COPY guard/ guard/
COPY local_server.py .
USER 10001:10001
EXPOSE 8080
CMD ["python", "local_server.py"]
