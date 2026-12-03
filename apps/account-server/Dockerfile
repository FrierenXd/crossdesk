FROM golang:1.26-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/crossdesk-account ./cmd/server

FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata
WORKDIR /app
COPY --from=builder /out/crossdesk-account /usr/local/bin/crossdesk-account
VOLUME ["/data"]
EXPOSE 8090
ENV LISTEN_ADDR=:8090
ENV DB_PATH=/data/account.db
ENTRYPOINT ["/usr/local/bin/crossdesk-account"]
