FROM python:3.12-slim

RUN groupadd -g 10001 appgroup && useradd -u 10001 -g appgroup -m appuser
WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app/ ./app/
USER 10001

EXPOSE 8000
CMD ["uvicorn", "app.service:app", "--host", "0.0.0.0", "--port", "8000"]
