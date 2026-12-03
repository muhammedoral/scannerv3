FROM python:3.12-slim

ARG INSTALL_NMAP=true
ARG INSTALL_NUCLEI=true
ARG INSTALL_NIKTO=true
ARG INSTALL_WAPITI=true
ARG INSTALL_FFUF=true
ARG INSTALL_CMSEEK=true
ARG INSTALL_SSLYZE=true
ARG TARGETARCH

WORKDIR /app

RUN addgroup --system app && adduser --system --ingroup app app \
    && mkdir -p /home/app \
    && chown app:app /home/app

ENV HOME=/home/app

RUN set -eu; \
    if [ "$INSTALL_NMAP" = "true" ] || [ "$INSTALL_NUCLEI" = "true" ] || [ "$INSTALL_NIKTO" = "true" ] || [ "$INSTALL_FFUF" = "true" ] || [ "$INSTALL_CMSEEK" = "true" ]; then \
        apt-get update; \
        packages="ca-certificates"; \
        if [ "$INSTALL_NMAP" = "true" ]; then packages="$packages nmap"; fi; \
        if [ "$INSTALL_NIKTO" = "true" ]; then packages="$packages perl libio-socket-ssl-perl libxml-writer-perl"; fi; \
        if [ "$INSTALL_NUCLEI" = "true" ] || [ "$INSTALL_NIKTO" = "true" ] || [ "$INSTALL_FFUF" = "true" ] || [ "$INSTALL_CMSEEK" = "true" ]; then packages="$packages curl"; fi; \
        if [ "$INSTALL_NUCLEI" = "true" ]; then packages="$packages unzip"; fi; \
        apt-get install -y --no-install-recommends $packages; \
        if [ "$INSTALL_NIKTO" = "true" ]; then \
            nikto_version="2.6.1"; \
            curl -fsSL "https://github.com/sullo/nikto/archive/refs/tags/${nikto_version}.tar.gz" -o /tmp/nikto.tar.gz; \
            mkdir -p /opt/nikto; \
            tar -xzf /tmp/nikto.tar.gz --strip-components=1 -C /opt/nikto; \
            chmod 0755 /opt/nikto/program/nikto.pl; \
            ln -s /opt/nikto/program/nikto.pl /usr/local/bin/nikto; \
            rm /tmp/nikto.tar.gz; \
        fi; \
        if [ "$INSTALL_NUCLEI" = "true" ]; then \
            nuclei_version="3.11.1"; \
            templates_version="10.5.3"; \
            case "$TARGETARCH" in \
                amd64) nuclei_arch="amd64"; nuclei_sha256="ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6" ;; \
                arm64) nuclei_arch="arm64"; nuclei_sha256="8044e3d9768ba0a744b2872c1a87e813006f013da97ca9f50f7661a4203bec07" ;; \
                *) echo "Unsupported TARGETARCH for Nuclei: $TARGETARCH" >&2; exit 1 ;; \
            esac; \
            nuclei_archive="/tmp/nuclei_${nuclei_version}_linux_${nuclei_arch}.zip"; \
            curl -fsSL "https://github.com/projectdiscovery/nuclei/releases/download/v${nuclei_version}/nuclei_${nuclei_version}_linux_${nuclei_arch}.zip" -o "$nuclei_archive"; \
            printf '%s  %s\n' "$nuclei_sha256" "$nuclei_archive" | sha256sum --check --status; \
            mkdir -p /tmp/nuclei-bin /opt/nuclei-templates; \
            unzip -q "$nuclei_archive" -d /tmp/nuclei-bin; \
            install -m 0755 /tmp/nuclei-bin/nuclei /usr/local/bin/nuclei; \
            curl -fsSL "https://github.com/projectdiscovery/nuclei-templates/archive/refs/tags/v${templates_version}.tar.gz" -o /tmp/nuclei-templates.tar.gz; \
            tar -xzf /tmp/nuclei-templates.tar.gz --strip-components=1 -C /opt/nuclei-templates; \
            rm -rf /tmp/nuclei-bin "$nuclei_archive" /tmp/nuclei-templates.tar.gz; \
        fi; \
        if [ "$INSTALL_FFUF" = "true" ]; then \
            ffuf_version="2.3.0"; \
            case "$TARGETARCH" in \
                amd64) ffuf_arch="amd64"; ffuf_sha256="b2a3c725fcb9da175159682f54d6e9149f2905b00d84d155e7efc5d599975ceb" ;; \
                arm64) ffuf_arch="arm64"; ffuf_sha256="e2d712615d53da797ee929006e41f2df5a7960a5353133db9c150ddaa22ae4e8" ;; \
                *) echo "Unsupported TARGETARCH for ffuf: $TARGETARCH" >&2; exit 1 ;; \
            esac; \
            ffuf_archive="/tmp/ffuf_${ffuf_version}_linux_${ffuf_arch}.tar.gz"; \
            curl -fsSL "https://github.com/ffuf/ffuf/releases/download/v${ffuf_version}/ffuf_${ffuf_version}_linux_${ffuf_arch}.tar.gz" -o "$ffuf_archive"; \
            printf '%s  %s\n' "$ffuf_sha256" "$ffuf_archive" | sha256sum --check --status; \
            mkdir -p /tmp/ffuf-bin; \
            tar -xzf "$ffuf_archive" -C /tmp/ffuf-bin; \
            install -m 0755 /tmp/ffuf-bin/ffuf /usr/local/bin/ffuf; \
            rm -rf /tmp/ffuf-bin "$ffuf_archive"; \
        fi; \
        if [ "$INSTALL_CMSEEK" = "true" ]; then \
            cmseek_version="v.1.1.3"; \
            curl -fsSL "https://github.com/Tuhinshubhra/CMSeeK/archive/refs/tags/${cmseek_version}.tar.gz" -o /tmp/cmseek.tar.gz; \
            mkdir -p /opt/cmseek; \
            tar -xzf /tmp/cmseek.tar.gz --strip-components=1 -C /opt/cmseek; \
            rm /tmp/cmseek.tar.gz; \
        fi; \
        rm -rf /var/lib/apt/lists/*; \
    fi

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
RUN set -eu; \
    python_packages=""; \
    if [ "$INSTALL_WAPITI" = "true" ]; then python_packages="$python_packages wapiti3==3.3.4"; fi; \
    if [ "$INSTALL_CMSEEK" = "true" ]; then python_packages="$python_packages requests>=2.32,<3"; fi; \
    if [ "$INSTALL_SSLYZE" = "true" ]; then python_packages="$python_packages sslyze==7.0.0"; fi; \
    if [ -n "$python_packages" ]; then pip install --no-cache-dir $python_packages; fi

COPY app ./app
COPY tests ./tests
RUN if [ -d /opt/nuclei-templates ]; then chown -R app:app /opt/nuclei-templates; fi

USER app

CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000}"]
