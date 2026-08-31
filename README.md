# ShortLink Gateway

ShortLink Gateway 是一个基于 Go 的短链接网关服务，支持多域名短链跳转、HMAC 签名保护的管理 API、Redis 存储和机器人 User-Agent 黑名单。

## 功能

- 多域名短链接 302 跳转
- Redis 域名白名单，防止未授权 Host 生成或访问短链
- Redis 存储短链映射
- HMAC-SHA256 管理 API 签名校验
- Nonce 防重放校验
- 机器人 User-Agent 黑名单
- 日志输出到 `logs/shortlink.log`
- 可选管理页静态文件服务

## 运行要求

- Go 1.26.0
- Redis 6+

## 项目结构

```text
cmd/shortlink/              服务入口
configs/config.yaml         默认配置
configs/COUNTER_Robots_list.txt
internal/                   后端业务代码
scripts/package-linux.sh    Linux 打包脚本
web/admin/                  可选管理页静态文件
```

## 本地运行

先启动 Redis，然后运行：

```bash
export SHORTLINK_CONFIG=./configs/config.yaml
go run ./cmd/shortlink
```

检查服务：

```bash
curl http://localhost:8080/healthz
```

如果本地保留了 `web/admin`，可以访问：

```text
http://localhost:8080/admin/
```

## 配置

默认配置文件是 `configs/config.yaml`：

```yaml
server:
  addr: ":8080"
  admin_dir: "web/admin"
  redirect_mode: "frame"

redis:
  addr: "127.0.0.1:6379"
  password: ""
  db: 0

security:
  api_key: "75a1a9b4a548f9a454fefdd687121c84"
  api_secret: "FhwEQneAslj7kP+RdgvYWg4z5DLpWE00p1IKQxYWJENm8jK8DjjcUxKyfcCCVlO0"
  timestamp_skew_seconds: 60
  nonce_ttl_seconds: 300

robots:
  blacklist_path: "configs/COUNTER_Robots_list.txt"
  redis_key: "robots:blacklist"

logging:
  dir: "logs"
  file: "shortlink.log"
```

配置文件会先加载，随后环境变量可以覆盖配置。

## 环境变量

```bash
SHORTLINK_CONFIG=./configs/config.yaml
SHORTLINK_SERVER_ADDR=:8080
SHORTLINK_ADMIN_DIR=./web/admin
SHORTLINK_REDIRECT_MODE=frame
SHORTLINK_ROBOTS_BLACKLIST=./configs/COUNTER_Robots_list.txt
SHORTLINK_ROBOTS_REDIS_KEY=robots:blacklist
SHORTLINK_LOG_DIR=./logs
SHORTLINK_LOG_FILE=shortlink.log

REDIS_ADDR=127.0.0.1:6379
REDIS_PASSWORD=
REDIS_DB=0

SHORTLINK_API_KEY=<your-api-key>
SHORTLINK_API_SECRET=<your-api-secret>
SHORTLINK_TIMESTAMP_SKEW_SECONDS=60
SHORTLINK_NONCE_TTL_SECONDS=300
```

## 打包 Linux 服务

执行：

```bash
./scripts/package-linux.sh
```

默认生成 Linux AMD64 包：

```text
dist/shortlink-gateway-linux-amd64-<version>.tar.gz
```

如果服务器是 Linux ARM64：

```bash
GOARCH_TARGET=arm64 ./scripts/package-linux.sh
```

也可以手动指定版本号：

```bash
VERSION=v1.0.0 ./scripts/package-linux.sh
```

## 打包产物

Linux 包默认只包含后端运行所需文件，不包含 `web` 目录：

```text
shortlink-gateway-linux-amd64-<version>/
  bin/shortlink-gateway
  configs/config.yaml
  configs/COUNTER_Robots_list.txt
  logs/
  start.sh
  README.deploy.txt
```

这样可以减小包体，并避免把前端静态文件或临时编辑器文件打进后端服务包。

## Linux 服务器部署

上传压缩包到服务器后执行：

```bash
tar -xzf shortlink-gateway-linux-amd64-<version>.tar.gz
cd shortlink-gateway-linux-amd64-<version>
```

按服务器 Redis 地址修改 `configs/config.yaml`，或用环境变量覆盖：

```bash
export REDIS_ADDR=127.0.0.1:6379
export REDIS_PASSWORD=
export REDIS_DB=0
export SHORTLINK_API_KEY=<your-api-key>
export SHORTLINK_API_SECRET=<your-api-secret>
```

启动：

```bash
./start.sh
```

日志默认输出到 `logs/shortlink.log`，同时保留控制台输出。

后台运行示例：

```bash
nohup ./start.sh > logs/console.log 2>&1 &
```

## 管理页

打包脚本不会把 `web` 目录放进 Linux 包。如果需要启用管理页，请单独上传管理页静态文件，例如：

```text
/opt/shortlink-admin/index.html
```

启动服务前设置：

```bash
export SHORTLINK_ADMIN_DIR=/opt/shortlink-admin
./start.sh
```

如果不部署管理页，`/admin/` 会返回 404，但短链跳转和 API 不受影响。

## 跳转模式

默认短链访问返回 iframe 隐式模式：

```yaml
server:
  redirect_mode: "frame"
```

`frame` 模式下，短链命中后服务端返回 `200 text/html`，浏览器地址栏保持短链域名。外层页面不会包含明文目标 URL，只会包含加密后的 `/_frame?to=<token>`；iframe 请求该地址后，服务端解密 token 并让 iframe 内部加载目标地址。

外层 `<title>` 会尝试在短超时内拉取目标页 HTML 的 title（内存缓存）；失败则回退为短链 Host。可配置：

```yaml
server:
  frame_title_timeout_seconds: 2   # 设为 -1 关闭
  frame_title_cache_ttl_seconds: 3600
```

如果需要恢复标准 302，可以改为：

```yaml
server:
  redirect_mode: "302"
```

如果需要不使用 iframe、但仍返回 HTML 页面内跳转，可以改为：

```yaml
server:
  redirect_mode: "implicit"
```

也可以用环境变量覆盖：

```bash
export SHORTLINK_REDIRECT_MODE=frame
```

域名白名单、机器人拦截、Redis 短链映射等逻辑保持不变。注意：iframe 模式能避免外层页面源码暴露目标 URL，但浏览器网络请求、目标站安全策略、`X-Frame-Options` 或 CSP 仍可能暴露或阻止目标页面加载。

## 常用接口

健康检查：

```bash
curl http://localhost:8080/healthz
```

短链接跳转：

```text
GET /{code}
```

管理 API：

```text
POST /api/domains/list
POST /api/domains/add
POST /api/domains/delete
POST /api/create
POST /api/query
POST /api/delete
POST /api/robots/list
POST /api/robots/add
POST /api/robots/delete
```

管理 API 需要携带 HMAC 签名请求头：

```text
X-API-Key
X-Timestamp
X-Nonce
X-Signature
```

## 注意事项

- Redis 必须先启动并可连接，否则服务启动会失败。
- 生产环境请使用你自己的 `SHORTLINK_API_KEY` 和 `SHORTLINK_API_SECRET`。
- 域名白名单 Key 格式是 `domain:{host}`，值为 `1`。
- 短链数据存储 Key 格式是 `sl:{host}:{code}`。
- 创建、查询、删除和跳转短链前都会校验域名白名单；请先通过管理页或 `/api/domains/add` 添加域名。
- Nonce 防重放数据存储在 Redis 中。
- 机器人黑名单会从配置文件加载，并同步到 Redis 指定 Key。
