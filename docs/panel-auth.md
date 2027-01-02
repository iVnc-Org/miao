# 面板密码登录

[文档目录](README.md)

默认使用单管理员密码登录。所有管理 API 和流量 WebSocket 均受会话保护，包含 localhost；登录页、图标、最小登录状态和登录接口允许匿名访问。不设默认密码。普通启动且未设置密码时，网页直接显示初始密码和确认密码，设置成功后自动登录进入面板。初始化接口只允许在认证文件不存在时执行，已配置或损坏的认证文件不能通过匿名初始化覆盖。首次开放普通模式面板后应及时完成初始化。

## 本次启动免密码

```bash
miao --nopasswd
miao --nopasswd --no-start           # 免密码进入面板，代理保持停止
```

`--nopasswd` 仅对当前进程生效，不能与 `--password` 或 `password set` 同用。浏览器自动建立会话并进入面板，隐藏修改密码和退出登录按钮。此模式不读取、创建或修改持久认证文件，已有密码原样保留；去掉参数重新启动后恢复正常密码规则。内置升级重启会保留 `--nopasswd`。

免密码省去口令验证，但管理 API 仍需会话 Cookie，写操作仍检查同源 Origin 和 CSRF，WebSocket 仍检查会话和 Origin。网页先读取认证状态，再通过同源 `POST /api/auth/login`、JSON `{}` 自动建立会话；只读状态接口不创建会话。此模式下网页初始化和改密接口返回 403。iVnc 默认以此参数启动嵌入面板，由 iVnc 控制外部访问；独立启动可按需显式启用。

## 设置和重置

```bash
miao password set                         # 终端交互输入两次，不回显；完成后退出
miao password set '新密码'                 # 设置/重置，完成后退出
miao --config /etc/miao/config.yaml password set
miao password set '新密码' --config /etc/miao/config.yaml
miao --password '密码'                    # 保存密码并启动
miao --password='密码' --config=/etc/miao/config.yaml
```

保持原有 root 运行要求。无终端时使用显式密码参数；密码以 `-` 开头时使用 `--password='-你的密码'`。只允许一份密码参数，拒绝空密码、控制字符或超过 4096 字节的密码；不修改首尾空格，支持中文和 shell 特殊字符（须正确引用）。错误和调试输出不包含密码值。命令参数仍可能被进程列表或 shell 历史记录，推荐交互设置。

`password set` 在配置加载、提取内核、启动 HTTP 或远程初始化之前执行并退出。不带密码普通启动沿用持久密码。每次显式使用 `--password` 都重设密码，旧会话失效；如果 systemd/Docker 启动命令长期携带旧密码，外部重启时会覆盖网页改密，应改用一次 `password set` 后普通启动。内置升级的 exec 重启移除密码参数，避免升级重放旧密码。

CLI 和网页使用相同的配置路径规则。多实例通过 `--config` 区分，认证文件为配置路径改扩展名 `.auth.json`，如 `/etc/miao/config.auth.json`；锁文件是 `.auth.json.lock`。密码按要求明文存储，仅同一运行账户拥有的普通文件且权限不开放给组/其他用户时允许读取。新文件权限 `0600`，新建父目录权限 `0700`，拒绝符号链接或不安全文件。

所有写入使用跨进程 flock、唯一临时文件、fsync 和原子替换。每次改密更新随机凭据版本；普通模式下服务端在请求时读取当前版本，CLI 改密无需重启。旧会话立即不能发起新请求；已开始的后台部署/升级继续执行。旧流量连接在一秒内检查到失效并断开。网页最多 15 秒检测会话状态，普通 API 的 401 会立即返回登录页。

普通模式下，认证文件不可读/损坏时管理接口保持锁定，不自动退回免登录。可用 CLI 修复损坏内容；不安全权限或所有者问题需先由管理员修复。忘记密码用本机 CLI 重置，无需旧密码；网页改密必须提供当前密码。

## 网页与会话

普通模式登录后通过右上角修改密码或退出。网页改密填写当前密码、新密码和确认密码，成功后所有会话失效，需要重新登录。取消/关闭清空密码字段。首次设置密码前显示网页初始化表单，不加载管理界面和后台轮询。也可预先用 CLI 设置，网页随后直接显示登录页。多个页面或 CLI 同时设置时在跨进程锁内仲裁；其他页面收到冲突后切换至登录。

会话为 256 位随机值，服务端内存保存，有效期 7 天，最多 256 个活动会话。Cookie 使用 HttpOnly、SameSite=Strict；HTTPS 登录附加 Secure（依据通过同源检查的 Origin，支持 TLS 反向代理）。Cookie 名按配置路径区分实例。重启/升级后会话失效，登录后恢复持久化任务进度。

浏览器不保存密码或会话令牌到 localStorage/sessionStorage，CSRF 凭证仅存在内存。写操作验证 CSRF 和同源 Origin；WebSocket 校验会话和 Origin。反向代理需保留外部 Host（含端口）、Origin 和 Cookie，不能让代理只给后端发送内部 Host。转发头不授予任何免鉴权权限。不支持跨域管理页面。

普通密码登录限速按真实连接 IP（不信任 X-Forwarded-For）控制：一分钟最多 10 次尝试，成功登录清除该 IP 的失败计数。反向代理后的用户共享代理 IP 的限速桶。HTTP 能正常使用，但密码、会话 Cookie 和提交的 SSH 凭据均未加密；建议 HTTPS 或 SSH 隧道。

## API

- `GET /api/auth/status`：是否配置、是否登录、`password_required`；有效会话才返回 CSRF 凭证。免密码模式不检查认证文件，`configured` 为 false、`password_required` 为 false。
- `POST /api/auth/setup`：仅未设置密码时可用，JSON `{ "password": "…", "confirm_password": "…" }`，验证同源 Origin，成功后设置会话 Cookie 并自动登录；已设置返回 409。
- `POST /api/auth/login`：普通模式使用 JSON `{ "password": "…" }`，免密码模式可用 `{}`；需匹配 Host 的 Origin。
- `POST /api/auth/logout`：会话 Cookie、Origin、`X-Miao-CSRF`。
- `PUT /api/auth/password`：同上，JSON `{ "current_password": "…", "new_password": "…" }`。
- `GET /api/status` 需要会话 Cookie。仅当 sing-box 没有响应时，`core_unresponsive_secs` 表示从首次失败的检查开始经过的秒数，此时 `running` 仍为真，`node_health.state` 为 `unknown`。`core_restart.state` 表示因没有响应而自动重启的状态，取值为 `restarting`（即将或正在重启）、`waiting`（`next_attempt_secs` 为距下次尝试的秒数）、`limited`（已达上限）或 `recovered`（恢复后 24 小时内，`count` 为自动重启成功次数，`last_restart_secs` 为距上次成功重启的秒数），其他情况下省略 `core_restart`。仅当代理未运行、启动失败且确认有遗留进程时，`leftover_core_pid` 返回其进程号。没有可用归属记录且严格核验发现旧代理遗留规则时，`leftover_rules` 返回可展示给用户的规则行；启动/停止进行中或核验不成立时省略。
- `POST /api/service/restart` 需要会话 Cookie、同源 Origin 和 `X-Miao-CSRF`。重启当前 sing-box，或结束已核实的遗留进程后重新启动。两者都不存在时返回 400。自动重启期间收到的首个重启请求会等待并返回本次自动重启的结果，不会重复重启。
- `POST /api/service/leftover-rules/clear` 需要会话 Cookie、同源 Origin 和 `X-Miao-CSRF`，JSON `{ "rules": [...] }` 必须和状态中的 `leftover_rules` 完全一致。请求只删除核验属于旧代理的规则、对应路由和 nftables 表，不启动代理、不改变模式；列表变化或没有可清理对象时返回 409。
- `GET /api/programs?names=curl,ssh` 需要会话 Cookie，返回最近联网的程序和草稿名称提示，最多 64 个名称，每个最多 255 字节。
- `GET /api/clash/connections` 需要会话 Cookie，返回当前连接。`DELETE /api/clash/connections/{id}` 关闭单条连接，`DELETE /api/clash/connections` 关闭全部连接，两者还需同源 Origin 和 `X-Miao-CSRF`。
- `POST /api/delays` 需要会话 Cookie、Origin 和 `X-Miao-CSRF`。可传 `{"names":["节点名"]}` 仅测试列表中的代理组成员，无请求体或省略 `names` 时测试全部成员。以 NDJSON 流返回当前选择、本次测试的节点总数和各节点延迟，正常结束时返回 `{"done":true}`。

其他管理 API 均需 Cookie；写操作另带 Origin 和 `X-Miao-CSRF`。认证响应和管理响应禁止缓存。密码不通过任何 API 返回。旧 `MIAO_VPS_TOKEN` 已无作用，浏览器旧 VPS 令牌记录会清理。
