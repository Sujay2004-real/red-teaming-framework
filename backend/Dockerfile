# Stage order matters for rebuild time. The scanner tools are large downloads,
# so they are installed in stages that never see application code. Editing the
# application then only repeats the short COPY steps at the end of this file.
# Keep application files out of scanner_dependencies and everything before it.
FROM python:3.12-slim-bookworm AS python_dependencies
WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt \
    && useradd --create-home --uid 10001 redteam \
    && mkdir -p /app/data && chown redteam:redteam /app/data

FROM python_dependencies AS api
COPY main.py database.py models.py worker.py ./
COPY modules/ ./modules/
COPY migrations/ ./migrations/
USER redteam
HEALTHCHECK --interval=15s --timeout=5s --start-period=30s CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/health', timeout=3)"
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]

FROM python_dependencies AS scanner_dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    nmap curl dnsutils traceroute whatweb sslscan sqlmap git wget unzip default-jre-headless \
    hydra smbclient proxychains4 openssh-client \
    && rm -rf /var/lib/apt/lists/*
# Reviewed immutable source revisions. Runtime updates are disabled by policy.
ARG EXPLOITDB_REVISION=150aef0e7c4757c9dff33016c8352671cdc9b454
ARG NUCLEI_TEMPLATES_REVISION=8e200457539ad6a70d0d94cf816935688ea65478
ARG NUCLEI_VERSION=3.11.1
ARG TARGETARCH
ARG NETEXEC_REVISION=89a698d93dfc101e7104d42523aac4765372cd7d
ARG ENUM4LINUX_NG_REVISION=f34e7bb3bc2bcd10267a7257fb3658154434ccf4
ARG ZAP_VERSION=2.17.0
# Revision of zaproxy/zaproxy that ships the docker/ baseline scripts matching
# the pinned ZAP release (commit touching docker/zap-baseline.py, 2026-07-06).
ARG ZAP_REVISION=d4ccc5801f34107a213fccd548139d191135b8e5
RUN git init /opt/exploitdb && cd /opt/exploitdb \
    && git remote add origin https://gitlab.com/exploit-database/exploitdb.git \
    && git fetch --depth 1 origin ${EXPLOITDB_REVISION} && git checkout FETCH_HEAD \
    && ln -s /opt/exploitdb/searchsploit /usr/local/bin/searchsploit \
    && rm -rf /opt/exploitdb/.git
RUN arch="${TARGETARCH:-$(dpkg --print-architecture)}" \
    && case "$arch" in amd64|arm64) ;; *) echo "Unsupported scanner architecture: $arch" >&2; exit 1 ;; esac \
    && wget -q https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_${arch}.zip -O /tmp/nuclei.zip \
    && unzip /tmp/nuclei.zip nuclei -d /usr/local/bin && rm /tmp/nuclei.zip \
    && git init /home/redteam/nuclei-templates && cd /home/redteam/nuclei-templates \
    && git remote add origin https://github.com/projectdiscovery/nuclei-templates.git \
    && git fetch --depth 1 origin ${NUCLEI_TEMPLATES_REVISION} && git checkout FETCH_HEAD \
    && rm -rf .git && chown -R redteam:redteam /home/redteam
RUN wget -q https://github.com/zaproxy/zaproxy/releases/download/v${ZAP_VERSION}/ZAP_${ZAP_VERSION}_Linux.tar.gz -O /tmp/zap.tar.gz \
    && tar -xzf /tmp/zap.tar.gz -C /opt && rm /tmp/zap.tar.gz \
    && ln -s /opt/ZAP_${ZAP_VERSION}/zap.sh /usr/local/bin/zap.sh \
    && mkdir -p /opt/redteam-zap \
    && wget -q https://raw.githubusercontent.com/zaproxy/zaproxy/${ZAP_REVISION}/docker/zap_common.py -O /opt/redteam-zap/zap_common.py \
    && wget -q https://raw.githubusercontent.com/zaproxy/zaproxy/${ZAP_REVISION}/docker/zap-baseline.py -O /opt/redteam-zap/zap-baseline.py \
    && ln -s /opt/ZAP_${ZAP_VERSION} /zap \
    && ln -s /opt/ZAP_${ZAP_VERSION}/zap.sh /opt/ZAP_${ZAP_VERSION}/zap-x.sh \
    && pip install --no-cache-dir setuptools==69.5.1 zaproxy==0.6.0 pyyaml==6.0.2
# The packaged baseline expects /zap/zap-x.sh. Each run also needs a writable,
# independent home for its automation plan, status file and Java configuration.
COPY zap_baseline_launcher.py /usr/local/bin/zap-baseline.py
RUN chmod +x /usr/local/bin/zap-baseline.py
RUN printf '{"nuclei":"%s","templates_revision":"%s","exploitdb_revision":"%s","netexec_revision":"%s","enum4linux_ng_revision":"%s","zap":"%s"}\n' "$NUCLEI_VERSION" "$NUCLEI_TEMPLATES_REVISION" "$EXPLOITDB_REVISION" "$NETEXEC_REVISION" "$ENUM4LINUX_NG_REVISION" "$ZAP_VERSION" > /opt/tool-versions.json
# Campaign tooling for the post-compromise kill chain. Every one is lab_only in
# the policy engine, so installing them here cannot widen what a production
# target permits. netexec provides nxc, impacket provides the impacket-* family,
# and enum4linux-ng is the maintained replacement for the Perl original that
# actually carries the command name the policy engine allows.
# msfconsole is deliberately NOT installed: it is VM-only and runs on the Kali
# attacker VM over SSH, which is also where a real exploit module belongs.
RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential \
    && git init /opt/enum4linux-ng && cd /opt/enum4linux-ng \
    && git remote add origin https://github.com/cddmp/enum4linux-ng.git \
    && git fetch --depth 1 origin ${ENUM4LINUX_NG_REVISION} && git checkout FETCH_HEAD \
    && pip install --no-cache-dir \
        "git+https://github.com/Pennyw0rth/NetExec.git@${NETEXEC_REVISION}" \
        /opt/enum4linux-ng \
    && apt-get purge -y --auto-remove build-essential \
    && rm -rf /var/lib/apt/lists/* /opt/enum4linux-ng/.git

# NetExec's reviewed revision requires older cryptography/requests releases than
# the API. Preserve its installed dependency tree in a private environment,
# then restore the API's exact pinned packages. Tool wrappers use the private
# interpreter and keep the logical impacket-* names the command policy accepts.
FROM scanner_dependencies AS scanner
COPY scanner_tool_isolation.py /opt/redteam-scanner/scanner_tool_isolation.py
RUN python /opt/redteam-scanner/scanner_tool_isolation.py
COPY --from=python_dependencies /usr/local/lib/python3.12/site-packages/ /usr/local/lib/python3.12/site-packages/
RUN pip install --no-cache-dir setuptools==69.5.1 zaproxy==0.6.0 pyyaml==6.0.2 \
    && python -m pip check
# Application code goes last so an update reuses every layer above.
COPY main.py database.py models.py worker.py ./
COPY modules/ ./modules/
COPY migrations/ ./migrations/
USER redteam
HEALTHCHECK --interval=15s --timeout=5s --start-period=30s CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/health', timeout=3)"
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
