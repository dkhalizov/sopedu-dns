# Static benchmark upstream image: docker build -t upstream-mock:bench bench/upstream-mock
FROM rust:1.100-alpine@sha256:18f976945a72e7862f00f6aa3b3c96e4abb0db4316dbb098498b0eb1b936c915 AS build
RUN apk add --no-cache musl-dev
WORKDIR /b
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked && cp target/release/upstream-mock /upstream-mock

FROM scratch
COPY --from=build /upstream-mock /upstream-mock
ENTRYPOINT ["/upstream-mock"]
