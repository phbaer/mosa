FROM alpine/git:latest
RUN apk add --no-cache age
COPY publish.sh /usr/local/bin/publish
ENTRYPOINT ["/bin/sh", "/usr/local/bin/publish"]
