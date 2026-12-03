FROM python:3.12-slim
RUN useradd --create-home --uid 10001 nexus
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY nexus ./nexus
USER nexus
ENTRYPOINT ["python", "-m", "nexus"]
CMD ["doctor"]
