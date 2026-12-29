# aiohttp 框架支持

`taint_flow_python_aiohttp_input` 为 YASA 增加 aiohttp Web 应用的入口识别和请求污点来源。它不依赖项目安装 aiohttp，适合对源码做离线静态分析。

## 支持范围

- `web.RouteTableDef` 或 `web.get` 风格的装饰器路由。
- `app.router.add_get/post/put/patch/delete/head/options`、`app.router.add_route`。
- `app.add_routes` 中通过 `web.get(path, handler)` 等声明式路由。
- `app.router.add_view`、`web.view` 注册的 `aiohttp.web.View`，包括 `get/post/put/patch/delete/head/options` 方法。
- 函数处理器第一个参数（通常是 `request`）作为 `PYTHON_INPUT` source。
- View 方法中的 `self.request` 作为 `PYTHON_INPUT` source。
- 随附 RuleConfig 覆盖 aiohttp 客户端 SSRF、`FileResponse` 路径穿越和重定向响应。

只有包含 aiohttp 导入语句的文件才会启用上述启发式识别，其他 Web 框架文件不会因同名路由装饰器被误判。`web.Application`、`RouteTableDef` 可以来自跨文件复用；处理器函数本身应与注册语句位于同一文件。

## 使用

```bash
npx tsx src/main.ts \
  --sourcePath /path/to/aiohttp-project \
  --language python \
  --analyzer PythonAnalyzer \
  --checkerPackIds taint-flow-python-default \
  --ruleConfigFile resource/example-rule-config/rule_config_aiohttp.json \
  --report /tmp/yasa-aiohttp-report
```

如果已有自己的 RuleConfig，只需在对应配置项的 `checkerIds` 中加入：

```json
"taint_flow_python_aiohttp_input"
```

## 示例

```python
from aiohttp import ClientSession, web

routes = web.RouteTableDef()


@routes.get("/fetch")
async def fetch(request):
    target = request.query["url"]
    async with ClientSession() as session:
        async with session.post(target) as response:
            return web.Response(text=await response.text())
```

`fetch` 会成为 HTTP EntryPoint，`request` 被标记为 `PYTHON_INPUT`；当污点流入 `session.post` 且 sink 身份能够解析为 `aiohttp.ClientSession.post` 时产生 SSRF finding。

## 验证

```bash
npm run test-python-aiohttp
npm run typecheck
```

不包含 aiohttp 导入的文件、未以 `/` 开头路径字面量装饰器、未注册的普通类方法均有反例测试。

## 已知边界

- Lambda 处理器、运行时动态拼装的路由和跨文件装饰器回调不会静态注册。
- aiohttp 客户端实例的类型和调用链仍依赖 YASA Python 分析器的既有解析能力。
- 本 checker 只定义框架入口和请求 source；数据库、命令执行等通用 sink 由调用方 RuleConfig 提供。
