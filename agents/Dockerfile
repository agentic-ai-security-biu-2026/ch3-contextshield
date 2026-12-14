FROM docker.io/library/python:3.12-slim
ARG AGENT
ENV AGENT=${AGENT} PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY agents/agentkit.py harness/observer.py agents/${AGENT}.py ./
CMD ["sh", "-c", "exec python \"$AGENT.py\""]
