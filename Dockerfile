FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    && (pip install --no-cache-dir maigret || echo "WARN: maigret install failed, /user falls back to quick checks")

COPY bot.py .

EXPOSE 7860
CMD ["python", "-u", "bot.py"]
