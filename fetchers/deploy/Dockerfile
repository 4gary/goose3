# One goosecoin-3 test fetcher (fetchers/a, b or c) against the public Rust test network, with the
# public test oracle keys. Build from the repository root: docker build -f fetchers/deploy/Dockerfile .
FROM python:3.13-slim
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev git ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY node/vendor/PINS node/vendor/PINS
COPY node/crates/goose-ffi/c node/crates/goose-ffi/c
COPY chain/lib chain/lib
COPY chain3 chain3
# ML-DSA-44 from the pinned mldsa-native source (chain3/native/build.sh checks the pin)
RUN PIN="$(awk '$1 == "mldsa-native" { print $2 }' node/vendor/PINS)" \
    && git clone -q https://github.com/pq-code-package/mldsa-native node/vendor/mldsa-native \
    && git -C node/vendor/mldsa-native checkout -q "$PIN" \
    && sh chain3/native/build.sh \
    && rm -rf node/vendor/mldsa-native/.git
COPY fetchers fetchers
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
CMD ["python3", "fetchers/deploy/start.py"]
