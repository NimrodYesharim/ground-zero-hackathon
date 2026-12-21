# One app image for every Ground Zero service. Builds on arm64 and amd64.
FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# Python packages from the hashed lock file only.
COPY requirements.lock /app/requirements.lock
RUN pip install --require-hashes --no-deps -r /app/requirements.lock

COPY src /app/src
COPY data /app/data
COPY db/migrations /app/db/migrations
COPY deploy /app/deploy
COPY tests /app/tests
COPY pyproject.toml /app/pyproject.toml

RUN useradd --create-home --uid 10001 gz && mkdir -p /scout /feed /app/data/recordings && chown -R gz /app/data /scout /feed
USER gz

# Every app container records at start whether it holds the answer key (only the scorer may), then runs its command.
ENTRYPOINT ["python", "-m", "groundzero.ops.selfcheck"]
