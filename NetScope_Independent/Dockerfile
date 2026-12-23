FROM node:22-bookworm-slim AS web
WORKDIR /web
COPY frontend/package*.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

FROM python:3.12-slim-bookworm AS engine
WORKDIR /project
RUN apt-get update && apt-get install -y --no-install-recommends g++ && rm -rf /var/lib/apt/lists/*
COPY src/ src/
COPY tools/ tools/
COPY tests/test_engine.py tests/test_engine.py
RUN mkdir build && g++ -std=c++17 -O2 -pthread -Wall -Wextra -Wpedantic src/netscope.cpp -o build/dpi_engine && python tools/generate_capture.py && python -m unittest discover -s tests -p test_engine.py -v

FROM python:3.12-slim-bookworm AS runtime
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends libstdc++6 && rm -rf /var/lib/apt/lists/* && useradd -m -u 10001 netscope
COPY requirements.txt .
RUN python -m pip install --no-cache-dir -r requirements.txt
COPY --from=engine /project/build/dpi_engine build/dpi_engine
COPY --from=engine /project/test_dpi.pcap test_dpi.pcap
COPY backend/ backend/
COPY --from=web /web/dist frontend/dist/
USER netscope
ENV NETSCOPE_LOCAL_UPLOADS=0 NETSCOPE_DATA=/tmp/netscope-data PYTHONUNBUFFERED=1 PORT=8000
EXPOSE 8000
CMD ["sh","-c","exec python -m uvicorn backend.main:app --host 0.0.0.0 --port ${PORT:-8000}"]
