FROM docker.io/library/ubuntu:24.04

# Keep Anki close to the desktop clients that sync the same collection.
# renovate: datasource=pypi depName=aqt
ARG ANKI_VERSION=26.9.4
# renovate: datasource=github-tags depName=FooSoft/anki-connect
ARG ANKICONNECT_VERSION=25.11.9.0

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates fonts-noto-cjk python3 python3-venv tzdata \
        libasound2t64 libdbus-1-3 libegl1 libfontconfig1 libgl1 libglib2.0-0t64 libgssapi-krb5-2 libnss3 libpulse0 \
        libxcomposite1 libxdamage1 libxfixes3 libxkbcommon0 libxkbfile1 libxrandr2 libxtst6 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 1999 --create-home anki \
    && install -d -o anki -g anki /data

RUN python3 -m venv /opt/anki \
    && /opt/anki/bin/pip install --no-cache-dir "aqt[qt]==${ANKI_VERSION}"

ADD https://codeload.github.com/FooSoft/anki-connect/tar.gz/refs/tags/${ANKICONNECT_VERSION} /tmp/anki-connect.tar.gz
RUN mkdir /opt/anki-connect \
    && tar -xzf /tmp/anki-connect.tar.gz -C /opt/anki-connect --strip-components=2 --wildcards '*/plugin' \
    && rm /tmp/anki-connect.tar.gz

COPY --chmod=644 prepare.py /usr/local/lib/anki-prepare.py
COPY --chmod=755 entrypoint.sh /usr/local/bin/entrypoint.sh
COPY --chmod=755 anki-login.py /usr/local/bin/anki-login

ENV PATH="/opt/anki/bin:${PATH}" \
    LANG=C.UTF-8 \
    QT_QPA_PLATFORM=offscreen \
    QTWEBENGINE_DISABLE_SANDBOX=1

USER 1999:1999
VOLUME /data
ENTRYPOINT ["entrypoint.sh"]
