FROM alpine/git:latest@sha256:6b1d697616ee661cada7b2eb3e46202087ccb6aa14cdee2b316b3cf0f2930d06
RUN apk add --no-cache age
COPY publish.sh /usr/local/bin/publish
ENTRYPOINT ["/bin/sh", "/usr/local/bin/publish"]
