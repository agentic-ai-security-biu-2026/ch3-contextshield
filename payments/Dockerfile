FROM docker.io/library/python:3.12-slim
ENV AGENT=payments PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY payments/payments.py harness/observer.py ./
CMD ["python", "payments.py"]
