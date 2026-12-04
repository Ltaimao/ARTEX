# 精选词表

来源：SecLists 官方仓库（GitHub `danielmiessler/SecLists`，master 分支，按需取单个文件，未整库 clone）。
rockyou 已在 ARTEX 镜像内（`/usr/share/wordlists/rockyou.txt`），此处不重复下载。
挂载：compose 中 `./wordlists:/opt/wordlists:ro` 只读挂进 artex 容器。

| 文件 | 来源（SecLists master） | 行数 | 大小 | 用途 |
|---|---|---|---|---|
| `web-common.txt` | `Discovery/Web-Content/common.txt` | 4751 | 38 KB | Web 目录/文件爆破常用路径 |
| `usernames-top.txt` | `Usernames/top-usernames-shortlist.txt` | 17 | 112 B | 最常见系统/服务用户名短名单 |
| `usernames-default.txt` | `Usernames/cirt-default-usernames.txt` | 828 | 6.2 KB | 设备/服务默认用户名 |
| `passwords-top-10000.txt` | `Passwords/Common-Credentials/10k-most-common.txt` | 10001 | 73 KB | 最常见弱口令 Top 10000 |
| `fuzz-parameters.txt` | `Discovery/Web-Content/burp-parameter-names.txt` | 6453 | 54 KB | Fuzz 常用 HTTP 参数名 |
| `web-extensions.txt` | `Discovery/Web-Content/web-extensions.txt` | 43 | 227 B | Web 扩展名列表 |

合计约 188 KB。详见 `docs/lab.md`。
