# syntax=docker/dockerfile:1
# One image for every role: web, worker, database migration and plain scans.
ARG PYTHON_IMAGE=python:3.13-alpine

FROM ${PYTHON_IMAGE} AS build
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1 PYTHONDONTWRITEBYTECODE=1
RUN python -m venv --without-pip /opt/app
WORKDIR /build
# Dependencies first, so that a code change does not download them again. Every file is pinned by
# hash: a package that was replaced on the index is refused.
COPY requirements.lock build-requirements.lock ./
RUN pip --python /opt/app/bin/python install --require-hashes --only-binary=:all: -r requirements.lock \
 && pip install --require-hashes --only-binary=:all: -r build-requirements.lock
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY src src
RUN pip wheel --no-deps --no-build-isolation --wheel-dir /dist . \
 && pip --python /opt/app/bin/python install --no-deps /dist/*.whl \
 && /opt/app/bin/python -m compileall -q /opt/app/lib

FROM ${PYTHON_IMAGE}
LABEL org.opencontainers.image.title="Security Headers Analyzer"
# Security updates that are newer than the base image, the time zones that schedules need, and no
# package installer: the running container never installs anything.
RUN apk upgrade --no-cache \
 && apk add --no-cache tzdata \
 && pip uninstall --yes --root-user-action=ignore pip \
 && rm -rf /usr/local/lib/python3*/ensurepip \
 && addgroup -S -g 10001 sha \
 && adduser -S -D -H -u 10001 -G sha -h /nonexistent -s /sbin/nologin sha
COPY --from=build /opt/app /opt/app
ENV PATH=/opt/app/bin:$PATH PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
USER 10001:10001
WORKDIR /tmp
EXPOSE 8080
STOPSIGNAL SIGTERM
ENTRYPOINT ["security-headers-analyzer"]
CMD ["--help"]
