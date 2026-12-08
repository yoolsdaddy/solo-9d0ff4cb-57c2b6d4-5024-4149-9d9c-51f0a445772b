# Shared image for router / backends / demo console.
FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /srv

# cryptography is only needed by the one-off certificate builder; the router
# itself is pure stdlib + PyYAML.
COPY requirements.txt /srv/requirements.txt
RUN pip install -r /srv/requirements.txt

COPY app /srv/app
COPY scripts /srv/scripts

# Certificates are generated at build time into /srv/certs and mounted over
# harmlessly if a volume is provided at runtime.
RUN python -I scripts/gen_certs.py /srv/certs

EXPOSE 443 8443 8000 8081
