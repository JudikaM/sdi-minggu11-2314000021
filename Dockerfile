FROM python:3.12-slim
# Pasang patch keamanan Debian yang sudah rilis tetapi belum masuk base image.
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y --no-install-recommends \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY app.py smoke.py test_app.py test_security.py ./
# Quality gate juga berjalan di environment build image.
RUN python -m unittest -v test_app test_security && rm test_app.py test_security.py
ARG APP_VERSION
ARG SOURCE_REVISION=local
LABEL org.opencontainers.image.version=$APP_VERSION
LABEL org.opencontainers.image.revision=$SOURCE_REVISION
ENV APP_VERSION=$APP_VERSION
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
USER 10001:10001
EXPOSE 8000
CMD ["python", "app.py"]
