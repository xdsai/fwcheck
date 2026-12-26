FROM ghcr.io/onekey-sec/unblob@sha256:8994f6f06b2052e16a99838aefa2d2a3f2c85ee9e86194c4a7d9ca91cb4dcbdd
COPY fwcheck /opt/fwcheck/fwcheck
ENV PYTHONPATH=/opt/fwcheck PYTHONUNBUFFERED=1 HOME=/tmp
WORKDIR /work
ENTRYPOINT ["python3", "-m", "fwcheck"]
