FROM python:3.12-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends tesseract-ocr tesseract-ocr-kaz tesseract-ocr-rus \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY server.py works.py ./
COPY public ./public
ENV PYTHONUNBUFFERED=1 DB_PATH=/data/app.db PORT=10000 OMP_THREAD_LIMIT=1
EXPOSE 10000
CMD ["python", "server.py"]
