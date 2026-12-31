# Multi-stage build: compile with g++, ship only the binary + samples.
FROM gcc:13-bookworm AS build
WORKDIR /src
COPY include/ include/
COPY src/ src/
COPY tests/ tests/
COPY Makefile ./
RUN make build test

FROM debian:bookworm-slim
WORKDIR /app
COPY --from=build /src/build/packet-analyser /usr/local/bin/packet-analyser
COPY sample-data/ sample-data/
ENTRYPOINT ["packet-analyser"]
CMD ["sample-data/mixed-traffic.hex"]
