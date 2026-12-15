FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src

WORKDIR /app

COPY pyproject.toml ./
RUN pip install --no-cache-dir numpy pandas httpx cryptography PyYAML

COPY src ./src
COPY config ./config
COPY scripts ./scripts

RUN useradd -m -u 10001 trader && mkdir -p /app/.runtime && chown -R trader:trader /app
USER trader

# Default is strictly PAPER 24x7 daemon; add --live --i-understand-real-money only after soak passes
CMD ["python3", "-m", "perp_alpha.runner", "--daemon"]
