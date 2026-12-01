FROM python:3.12-alpine

WORKDIR /app
COPY hub.py /app/hub.py
COPY agents /app/agents
COPY web /app/web

ENV MCP_HUB_HOST=0.0.0.0
ENV MCP_HUB_PORT=8787

EXPOSE 8787
CMD ["python3", "/app/hub.py"]
