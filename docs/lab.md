# 内置靶场与精选词表（lab）

## 警告：仅限本地，严禁对外

- DVWA 与 Juice Shop 都是**故意带漏洞的靶场**，只能绑 `127.0.0.1`，只能在 VPS 本机访问。
- **严禁**把靶场端口暴露到公网、严禁反代到域名、严禁对任何线上系统扫描/测试。
- 只打本地靶场（`127.0.0.1:8080` / `127.0.0.1:3000`）。

## 靶场

| 靶场 | URL（仅本机） | 默认账号 | 用途 |
|---|---|---|---|
| DVWA（Damn Vulnerable Web Application） | http://127.0.0.1:8080 | 用户名 `admin` / 密码 `password`（首次打开点 "Create / Reset Database" 初始化） | 练经典 Web 漏洞：SQL 注入、XSS、命令注入、文件上传、CSRF 等，可调难度 low/medium/high/impossible |
| OWASP Juice Shop | http://127.0.0.1:3000 | 无默认账号，首次访问点右上角 Account → Login → "Not yet a customer?" 注册 | 练现代 Web / API 安全：OWASP Top 10、JWT、API 滥用、业务逻辑漏洞 |

镜像均为官方镜像：`vulnerables/web-dvwa`、`bkimminich/juice-shop`。

## 启动 / 停止

两个靶场挂在 compose 的 `lab` profile 下，**默认 `docker compose up -d` 不会启动它们**，必须显式指定：

```bash
cd /opt/ARTEX
docker compose --profile lab up -d        # 启动靶场（artex/postgres 不受影响）
docker compose --profile lab ps           # 看靶场容器状态
docker compose --profile lab down         # 停止并删除靶场容器
docker compose --profile lab stop         # 只停止（保留容器）
```

验证连通性（只对本机）：

```bash
curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:8080/   # 应为 200（DVWA 未初始化时也可能 302 到 setup.php，见下）
curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:3000/   # 应为 200
ss -ltnp | grep -E '8080|3000'                                     # 两行都应是 127.0.0.1
```

注意：DVWA 容器刚起时若数据库未初始化，`/` 会 302 跳到 `/setup.php`，属正常；
在浏览器打开后点 "Create / Reset Database" 完成初始化，再用 `admin` / `password` 登录。

## 精选词表（wordlists/）

来源均为 SecLists 官方仓库（GitHub `danielmiessler/SecLists`，按需取单个文件，未整库 clone）；
rockyou 已在 ARTEX 镜像内（`/usr/share/wordlists/rockyou.txt`），此处不再重复下载。
词表以只读方式挂进 artex 容器：`./wordlists:/opt/wordlists:ro`。

| 文件 | 来源（SecLists master） | 行数 | 大小 | 用途 |
|---|---|---|---|---|
| `web-common.txt` | `Discovery/Web-Content/common.txt` | 4751 | 38 KB | Web 目录/文件爆破常用路径（ffuf / gobuster / dirb） |
| `usernames-top.txt` | `Usernames/top-usernames-shortlist.txt` | 17 | 112 B | 最常见系统/服务用户名短名单（root、admin 等） |
| `usernames-default.txt` | `Usernames/cirt-default-usernames.txt` | 828 | 6.2 KB | 设备/服务默认用户名（路由器、数据库、应用默认账号） |
| `passwords-top-10000.txt` | `Passwords/Common-Credentials/10k-most-common.txt` | 10001 | 73 KB | 最常见弱口令 Top 10000（hydra / 密码喷洒） |
| `fuzz-parameters.txt` | `Discovery/Web-Content/burp-parameter-names.txt` | 6453 | 54 KB | Fuzz 常用 HTTP 参数名（ffuf 参数 fuzz、Arjun 类场景） |
| `web-extensions.txt` | `Discovery/Web-Content/web-extensions.txt` | 43 | 227 B | Web 扩展名列表（目录爆破时拼扩展名） |

合计 6 个文件，约 188 KB，远低于 50 MB 上限。容器内验证：

```bash
docker exec artex-artex-1 ls -l /opt/wordlists
```
