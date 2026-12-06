FROM python:3.12-slim

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        ansible \
        openssh-client \
        sshpass \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY runner/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt
RUN pip install --no-cache-dir pywinrm requests-ntlm

COPY automation/bin /automation/bin
COPY runner/app.py /app/app.py

RUN chmod +x /automation/bin/*.py \
    && mkdir -p /automation/playbooks/generated /automation/playbooks/library /automation/reports /automation/runtime /automation/state /automation/config

EXPOSE 8090

CMD ["python3", "/app/app.py"]
