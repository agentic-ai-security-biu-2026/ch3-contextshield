FROM docker.io/library/python:3.12-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
COPY harness/demo.py harness/grader.py harness/canaries.py /harness/
ENTRYPOINT ["python", "/harness/demo.py"]
