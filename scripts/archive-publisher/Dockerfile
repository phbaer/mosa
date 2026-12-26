FROM alpine/git:latest@sha256:9715cfe170c5ace9f686bf65e325bca30296b8ad7ba20a910e4db2df17a224d5
RUN apk add --no-cache age
COPY publish.sh /usr/local/bin/publish
ENTRYPOINT ["/bin/sh", "/usr/local/bin/publish"]
