# syntax=docker/dockerfile:1
#
# 运行镜像（不在镜像里编译）：只装常用工具，放入**预编译好的 Linux 单二进制**。
# 二进制由 CI 的 binaries job 交叉编译（纯 Go、无 QEMU），按目标架构放在
# 构建上下文的 dist/<TARGETARCH>/artex。这样多架构构建时 arm64 只需模拟 apt 层，
# 不再模拟 Next/Go 编译，速度快得多。
#
# 本地手动构建镜像时，先自行准备二进制：
#   cd web && npm run build:static && cd ..
#   cp -r web/out server/webui/dist
#   CGO_ENABLED=0 GOARCH=amd64 go build -tags embedui -o dist/amd64/artex ./cmd/artex
#   docker build -t artex:local .
FROM python:3.12-slim-bookworm
ARG TARGETARCH
# 常用工具：ripgrep / curl / vim，加一批 recon 常备件（按需增删）。
# Node 从 NodeSource 装 22.x，与前端构建使用的主版本一致。
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates ripgrep curl wget vim git jq unzip \
      tzdata \
      dnsutils iputils-ping netcat-openbsd inetutils-telnet whois nmap \
    && curl -fsSL https://deb.nodesource.com/setup_22.x | bash - \
    && apt-get install -y --no-install-recommends nodejs \
    && rm -rf /var/lib/apt/lists/*
# 渗透常用件（2026-12-04 补）：sqlmap / hydra / gobuster / nikto / whatweb / smbclient + rockyou 口令字典。
RUN apt-get update && apt-get install -y --no-install-recommends \
      sqlmap hydra gobuster whatweb smbclient libnet-ssleay-perl \
    && rm -rf /var/lib/apt/lists/* \
    && git clone --depth 1 https://github.com/sullo/nikto /opt/nikto \
    && ln -s /opt/nikto/program/nikto.pl /usr/local/bin/nikto \
    && mkdir -p /usr/share/wordlists \
    && curl -fsSL https://github.com/danielmiessler/SecLists/raw/master/Passwords/Leaked-Databases/rockyou.txt.tar.gz -o /tmp/rockyou.tar.gz \
    && tar -xzf /tmp/rockyou.tar.gz -C /usr/share/wordlists \
    && rm -f /tmp/rockyou.tar.gz
# 第二批渗透工具（2026-12-04 补）：nuclei/ffuf/subfinder/httpx（GitHub release 二进制）、
# exploitdb + searchsploit（浅克隆）、masscan/john/hashcat/7z/innoextract（apt）、impacket/enum4linux-ng（pip）。
# 注：enum4linux 不在 Debian bookworm，改用 pip 的 enum4linux-ng。
RUN apt-get update && apt-get install -y --no-install-recommends \
      masscan john hashcat p7zip-full innoextract libxml-writer-perl \
    && rm -rf /var/lib/apt/lists/* \
    && python3 -m pip install --break-system-packages --no-cache-dir impacket ldap3 PyYAML \
    && git clone --depth 1 https://gitlab.com/exploit-database/exploitdb.git /opt/exploitdb \
    && ln -s /opt/exploitdb/searchsploit /usr/local/bin/searchsploit \
    && git clone --depth 1 https://github.com/ciscoCXSecurity/enum4linux-ng.git /opt/enum4linux-ng \
    && chmod +x /opt/enum4linux-ng/enum4linux-ng.py && ln -s /opt/enum4linux-ng/enum4linux-ng.py /usr/local/bin/enum4linux-ng \
    && for spec in "ffuf/ffuf:ffuf:tar.gz" "projectdiscovery/nuclei:nuclei:zip" "projectdiscovery/subfinder:subfinder:zip" "projectdiscovery/httpx:httpx:zip"; do \
         repo="${spec%%:*}"; rest="${spec#*:}"; tool="${rest%%:*}"; ext="${rest##*:}"; \
         tag=$(curl -fsSL https://api.github.com/repos/$repo/releases/latest | jq -r .tag_name); \
         ver="${tag#v}"; \
         curl -fsSL https://github.com/$repo/releases/download/$tag/${tool}_${ver}_linux_amd64.${ext} -o /tmp/${tool}.${ext}; \
         if [ "$ext" = "zip" ]; then unzip -o /tmp/${tool}.zip -d /usr/local/bin ${tool}; else tar -xzf /tmp/${tool}.tar.gz -C /usr/local/bin ${tool}; fi; \
         rm -f /tmp/${tool}.${ext}; \
       done
# enum4linux-ng 依赖的 Samba 工具（nmblookup / net）。
RUN apt-get update && apt-get install -y --no-install-recommends samba-common-bin \
    && rm -rf /var/lib/apt/lists/*
# 预装 Playwright MCP 与 CLI（全局），运行时优先直接调用 playwright-mcp，无需 npx 联网下载。
# 必须通过 playwright-mcp 自身的 install-browser 安装对应版本的 chromium 及其系统依赖，
# 避免全局 playwright 与 @playwright/mcp 内置 playwright-core 版本不一致导致找不到浏览器可执行文件。
RUN npm install -g @playwright/mcp@latest @playwright/cli@latest \
    && playwright-mcp --version \
    && playwright-cli --help \
    && playwright-mcp install-browser --with-deps chromium \
    && playwright-cli install-browser chromium \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
ENV TZ=Asia/Shanghai
# 预编译好的对应架构二进制（dist/amd64/artex 或 dist/arm64/artex）
COPY dist/${TARGETARCH}/artex /app/artex
# 守护启动脚本：进程退出后按退出码决定是否重新拉起，页面一键更新靠它完成换装。
# 它同时负责把 SIGTERM 转发给 artex —— docker stop 只把信号发给 PID 1，
# 不转发的话 artex 收不到、做不了优雅关闭，10 秒后被 SIGKILL 硬杀。
COPY start.sh /app/start.sh
RUN chmod +x /app/artex /app/start.sh
COPY skills/ /app/skills/
# data/（SQLite + jwt.key）持久化点
VOLUME ["/app/data"]
EXPOSE 8787 8788
ENTRYPOINT ["/app/start.sh"]
CMD ["-addr", ":8787", "-proxy", ":8788"]
