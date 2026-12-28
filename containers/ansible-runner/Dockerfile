FROM ghcr.io/astral-sh/uv:0.11.32 AS uv

FROM docker.io/library/python:3.15-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends git openssh-client \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 65532 --home-dir /work --shell /usr/sbin/nologin runner \
    && install -d -o runner -g runner /work

COPY --from=uv /uv /usr/local/bin/uv

# "ansible" is the repository's ansible/ folder, passed as a named build context.
WORKDIR /opt/ansible
COPY --from=ansible pyproject.toml uv.lock requirements.yml ./
RUN uv sync --locked --no-dev --no-cache

ENV PATH="/opt/ansible/.venv/bin:${PATH}" \
    ANSIBLE_COLLECTIONS_PATH=/opt/ansible/dependencies \
    ANSIBLE_ROLES_PATH=/opt/ansible/dependencies:/work/iac/ansible/roles \
    PYTHONUNBUFFERED=1

RUN ansible-galaxy collection install -r requirements.yml -p dependencies \
    && ansible-galaxy role install -r requirements.yml -p dependencies \
    && rm -rf /root/.ansible

COPY run.py /usr/local/bin/ansible-runner

USER 65532:65532
WORKDIR /work
ENTRYPOINT ["python3", "/usr/local/bin/ansible-runner"]
