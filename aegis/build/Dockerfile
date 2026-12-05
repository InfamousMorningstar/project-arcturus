FROM python:3.12-slim
RUN pip install --no-cache-dir anthropic tzdata
WORKDIR /app
USER 568:568
CMD ["python3", "-u", "-I", "/app/brain.py"]
