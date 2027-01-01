FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    LAB_LLM=mock \
    LAB_DEFENSE=0

WORKDIR /app

COPY requirements.txt requirements-dev.txt requirements-integrations.txt requirements-lock.txt ./
RUN pip install --no-cache-dir --require-hashes -r requirements-lock.txt

RUN useradd --create-home --uid 10001 lab
COPY --chown=lab:lab . .
RUN chown lab:lab /app
USER lab

EXPOSE 8077

HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
  CMD python -c "import sys,urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8077/health', timeout=2).status == 200 else 1)"

CMD ["python", "-m", "uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8077"]