# Synthetic data machine for the local OOB lab playground.
# Runs on the rootless Podman floci-net and writes synthetic data into Floci.
ARG BASE_IMAGE=docker.io/library/python:3.13-alpine
FROM ${BASE_IMAGE}

ARG BOTO3_VERSION=1.44.4
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
RUN pip install --no-cache-dir "boto3==${BOTO3_VERSION}" \
 && adduser -D -u 10001 synth

COPY generator.py /app/generator.py
USER synth

ENTRYPOINT ["python3", "/app/generator.py"]
CMD ["--loop", "--interval", "30", "--count", "3"]
