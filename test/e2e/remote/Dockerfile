# SSH, restic REST server and an S3 gateway in one container, for tests only.
ARG BASE=snaphound:local
FROM restic/rest-server:latest AS rest
FROM versity/versitygw:latest AS s3
FROM ${BASE}
USER 0
RUN apt-get update && apt-get install -y --no-install-recommends openssh-server openssl \
    && useradd --create-home --shell /bin/bash repo && install -d /run/sshd
COPY --from=rest /usr/bin/rest-server /usr/local/bin/
COPY --from=s3 /usr/local/bin/versitygw /usr/local/bin/
COPY server.sh /usr/local/bin/server.sh
RUN chmod 0755 /usr/local/bin/server.sh
HEALTHCHECK NONE
ENTRYPOINT ["/usr/local/bin/server.sh"]
