FROM kalilinux/kali-rolling

ENV DEBIAN_FRONTEND=noninteractive
ENV GO_VERSION=1.22.4
ENV GOPATH=/root/go
ENV PATH=$PATH:/usr/local/go/bin:/root/go/bin

# ── System deps ──────────────────────────────────────────────────────────────
RUN apt-get update -qq && apt-get install -y --no-install-recommends \
    python3 python3-pip python3-venv \
    curl wget git unzip \
    nikto sqlmap \
    # jq — JSON processing for nuclei / raw output parsing
    jq \
    # dig — CNAME resolution for subdomain takeover checks
    dnsutils \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# ── AWS CLI v2 (arch-aware) ───────────────────────────────────────────────────
# Supports both amd64 (x86_64) and arm64 for M-series Mac build hosts
RUN ARCH=$(uname -m) && \
    if [ "$ARCH" = "aarch64" ] || [ "$ARCH" = "arm64" ]; then \
        AWS_ARCH="aarch64"; \
    else \
        AWS_ARCH="x86_64"; \
    fi && \
    curl -fsSL "https://awscli.amazonaws.com/awscli-exe-linux-${AWS_ARCH}.zip" -o /tmp/awscliv2.zip && \
    unzip -q /tmp/awscliv2.zip -d /tmp/awscli && \
    /tmp/awscli/aws/install --bin-dir /usr/local/bin --install-dir /usr/local/aws-cli && \
    rm -rf /tmp/awscliv2.zip /tmp/awscli && \
    aws --version

# ── Go runtime (arch-aware) ───────────────────────────────────────────────────
RUN ARCH=$(uname -m) && \
    if [ "$ARCH" = "aarch64" ] || [ "$ARCH" = "arm64" ]; then \
        GO_ARCH="arm64"; \
    else \
        GO_ARCH="amd64"; \
    fi && \
    curl -fsSL "https://go.dev/dl/go${GO_VERSION}.linux-${GO_ARCH}.tar.gz" \
    | tar -C /usr/local -xz

# ── Go-based security tools ───────────────────────────────────────────────────
RUN go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest && \
    go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest && \
    go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest && \
    go install -v github.com/projectdiscovery/katana/cmd/katana@latest && \
    go install -v github.com/projectdiscovery/ffuf/v2@latest && \
    go install -v github.com/hahwul/dalfox/v2@latest && \
    go install -v github.com/lc/gau/v2/cmd/gau@latest && \
    go install -v github.com/tomnomnom/waybackurls@latest

# ── feroxbuster (arch-aware) ──────────────────────────────────────────────────
# Uses musl-static aarch64 build for arm64, x86_64 for everything else
RUN ARCH=$(uname -m) && \
    if [ "$ARCH" = "aarch64" ] || [ "$ARCH" = "arm64" ]; then \
        FEROX_ARCH="aarch64-linux-feroxbuster"; \
    else \
        FEROX_ARCH="x86_64-linux-feroxbuster"; \
    fi && \
    curl -sL "https://github.com/epi052/feroxbuster/releases/latest/download/${FEROX_ARCH}.zip" \
        -o /tmp/ferox.zip && \
    unzip -q /tmp/ferox.zip -d /usr/local/bin && \
    chmod +x /usr/local/bin/feroxbuster && \
    rm /tmp/ferox.zip

# ── Python tools ──────────────────────────────────────────────────────────────
RUN pip3 install --no-cache-dir --break-system-packages \
    boto3 \
    semgrep \
    arjun

# ── SecLists wordlists ────────────────────────────────────────────────────────
# Clones the most-used lists only (shallow) — avoids pulling the full ~1.8 GB repo
RUN mkdir -p /opt/wordlists && \
    git clone --depth 1 --filter=blob:none --sparse \
        https://github.com/danielmiessler/SecLists.git /opt/wordlists/SecLists && \
    cd /opt/wordlists/SecLists && \
    git sparse-checkout set \
        "Discovery/Web-Content/common.txt" \
        "Discovery/Web-Content/directory-list-2.3-medium.txt" \
        "Discovery/Web-Content/big.txt" \
        "Fuzzing/LFI/LFI-Jhaddix.txt" && \
    ln -sf /opt/wordlists/SecLists /usr/share/wordlists/SecLists

# ── Update nuclei templates ───────────────────────────────────────────────────
RUN nuclei -update-templates -silent || true

# ── Workspace ─────────────────────────────────────────────────────────────────
WORKDIR /vuln-workflow
COPY workflow.py web_hunter.py ./

# Reports output dir (mount a host volume here)
RUN mkdir -p /reports

ENTRYPOINT ["python3"]
