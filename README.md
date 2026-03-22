# pinix-registry

最小可运行的 Pinix Registry Server，使用 Go 实现。

特性：

- SQLite 存包元数据、用户、token、dist-tags
- 本地文件系统存 `pinix.json` 副本和 tarball
- Bearer token 认证：注册、登录、`whoami`
- 包发布、查询、搜索、下载、撤回版本、dist-tags
- npm 兼容入口：`GET /:name`、`GET /:name/-/:tarball`、`PUT /:name`、`GET /-/whoami`
- 非 Pinix 包的 GET 请求代理到 npm upstream

## 运行

```bash
go build -o pinix-registry .
./pinix-registry --port 8080
```

可选参数：

- `--port`：监听端口，默认 `8080`
- `--data-dir`：数据目录，默认 `data`

运行时数据会写到：

- `data/registry.db`
- `data/packages/`
- `data/tarballs/`

## API

已实现的核心接口：

- `POST /auth/register`
- `POST /auth/login`
- `GET /auth/whoami`
- `GET /-/whoami`
- `GET /packages/:name`
- `GET /packages/:name/:version`
- `GET /packages/:name/-/:name-:version.tgz`
- `PUT /packages/:name`
- `DELETE /packages/:name/:version`
- `GET /search?q=:query&domain=:domain&type=:type`
- `GET /packages/:name/dist-tags`
- `PUT /packages/:name/dist-tags/:tag`
- `GET /:name`
- `GET /:name/-/:tarball`
- `PUT /:name`

## 示例

注册：

```bash
curl -sS -X POST http://localhost:8080/auth/register \
  -H 'Content-Type: application/json' \
  -d '{"username":"demo","email":"demo@example.com","password":"secret"}'
```

发布：

```bash
curl -sS -X PUT http://localhost:8080/packages/test-clip \
  -H "Authorization: Bearer <token>" \
  -F 'manifest={"name":"test-clip","version":"0.1.0","type":"clip","description":"test package","commands":[{"name":"run"}]}' \
  -F 'tarball=@test.tgz'
```

查询：

```bash
curl -sS http://localhost:8080/packages/test-clip
curl -sS http://localhost:8080/packages/test-clip/0.1.0
curl -sS http://localhost:8080/search?q=test
curl -sS http://localhost:8080/packages/test-clip/dist-tags
curl -sS http://localhost:8080/test-clip
```

下载 tarball：

```bash
curl -sS -OJ http://localhost:8080/packages/test-clip/-/test-clip-0.1.0.tgz
```

设置 dist-tag：

```bash
curl -sS -X PUT http://localhost:8080/packages/test-clip/dist-tags/beta \
  -H "Authorization: Bearer <token>" \
  -H 'Content-Type: application/json' \
  -d '"0.1.0"'
```

## 验证

```bash
go test ./...
go build ./...
```
