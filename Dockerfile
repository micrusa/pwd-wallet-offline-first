FROM rust:1.96-trixie AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p pwdwallet-server

FROM debian:trixie-slim
RUN install -d -m 0700 -o 10001 -g 10001 /data
COPY --from=build /src/target/release/pwdwallet-server /usr/local/bin/pwdwallet-server

USER 10001:10001
ENV PWDWALLET_BIND=0.0.0.0:3000 \
    PWDWALLET_DB=/data/server.sqlite
EXPOSE 3000
CMD ["/usr/local/bin/pwdwallet-server"]
