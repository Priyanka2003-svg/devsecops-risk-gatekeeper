FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Pre-train model at image build time
RUN python ml/train.py

ENTRYPOINT ["python", "demo.py"]
CMD ["--help"]
