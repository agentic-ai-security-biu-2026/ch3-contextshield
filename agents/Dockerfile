FROM docker.io/library/python:3.12-slim
WORKDIR /app
ARG AGENT=intake
COPY agents/agentkit.py .
COPY agents/${AGENT}.py ./agent.py
COPY harness/observer.py ./observer.py
ENV AGENT=${AGENT}
EXPOSE 8080
CMD ["python", "agent.py"]
