FROM python:3.12-slim
WORKDIR /app
COPY server.py ./
COPY public ./public
ENV PYTHONUNBUFFERED=1 DB_PATH=/data/app.db PORT=10000
EXPOSE 10000
CMD ["python", "server.py"]
