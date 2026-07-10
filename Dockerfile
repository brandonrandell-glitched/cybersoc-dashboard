FROM python:3.11-slim

WORKDIR /app

# Install dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy source
COPY . .

# Create data directory
RUN mkdir -p data

# Default environment
ENV PORT=8080
ENV LOOKBACK_DAYS=7

EXPOSE 8080

# Collect data then start server
CMD ["bash", "-c", "python3 data_collector.py --days ${LOOKBACK_DAYS} && python3 server.py"]
