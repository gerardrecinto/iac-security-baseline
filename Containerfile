FROM docker.io/library/python:3.12-slim

WORKDIR /app
COPY tools/controlmap.py tools/controlmap.py
COPY controls/ controls/
COPY modules/baseline/ modules/baseline/
COPY docs/ docs/

USER 10001:10001
ENTRYPOINT ["python3", "tools/controlmap.py"]
CMD ["check"]
