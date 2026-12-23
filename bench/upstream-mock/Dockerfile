# Static benchmark upstream image: docker build -t upstream-mock:bench bench/upstream-mock
FROM rust:1.100-alpine@sha256:1906bb6dd3d6de828a5b0707f06fb35c1f1de4e79c3bceb0193df54e7caa6d32 AS build
RUN apk add --no-cache musl-dev
WORKDIR /b
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked && cp target/release/upstream-mock /upstream-mock

FROM scratch
COPY --from=build /upstream-mock /upstream-mock
ENTRYPOINT ["/upstream-mock"]
