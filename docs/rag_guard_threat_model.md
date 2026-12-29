# rag-guard 威胁模型与已知限制（一页版）

**定位**：`rag-guard` 是嵌入 RAG / Agent 应用的**确定性 AI 安全网关**：在知识入库、工具调用、模型/HTTP 响应三条边界做阻断、脱敏与审计。它不是通用 WAF、不是语义级大模型安全分类器，也不能替代鉴权、网络隔离、最小权限和模型侧提示词加固。

## 保护对象与信任边界

| 边界 | 不可信输入 | 主要防线 |
|---|---|---|
| 知识入库 | 不可信文档、JSON/表单/multipart 上传、gzip/deflate 请求体 | `scan_text` 与 ASGI/WSGI 中间件扫描提示注入、隐藏承载、编码/零宽/HTML 注释/Markdown alt 与密钥字面量（`RG012` 与 DLP 共用内置字面量规则及 `dlp.extra_patterns`，并检查标准/无 padding/URL-safe Base64、JSON Unicode 转义、URL 百分号编码、HTML 实体编码、HTML 标签与 Markdown 强调/行内代码拆分载荷还原后的密钥与注入；1.0.35 增加逐字符去混淆视图，覆盖单字符/混合/嵌套最多 8 轮的编码变体）等；urlencoded 字段名与值、multipart 字段名与上传文件名共同扫描；不支持或畸形入库默认 fail-closed，请求体超限返回 413 |
| 工具调用 | 被投毒上下文诱发的 `read_file` / `list_dir` / `http_get` 等调用 | `SafeToolkit` 路径白名单与符号链接逃逸检查、HTTP scheme/host/path/query 白名单（支持 `application/yaml`/`application/x-yaml`/`text/yaml`/`text/x-yaml`/`+yaml` 与 `text/csv`/`application/csv`/`+csv`/`text/tab-separated-values` 文本响应）、默认拒绝私网地址与出站、URL 密钥阻断（含百分号解码后的路径、query 键值与 fragment）与审计/拒绝参数脱敏独立于输出 DLP 开关、HTTP 总时长硬截止（含 DNS 解析等待且并发槽位有界）防慢速 DNS 与慢速滴流、未知工具默认拒绝、结果 DLP（含 `.yaml`/`.yml` 文件与 YAML HTTP 响应的块映射凭据键脱敏、`.csv`/`.tsv` 文件与 CSV/TSV HTTP 响应按表头凭据列整值脱敏） |
| 响应输出 | 模型回答、工具结果、JSON/文本/YAML/CSV/TSV/urlencoded 表单/SSE/NDJSON 响应、压缩响应、ASGI WebSocket 出站文本帧与 UTF-8/UTF-16/UTF-32 BOM 二进制帧、ASGI WebSocket 入站文本/UTF-8/UTF-16/UTF-32 BOM 二进制帧入库扫描、WebSocket 握手/拒绝响应头与拒绝正文 DLP、ASGI `http.response.trailers` 头 DLP、WebSocket close reason 文本 DLP、gzip/deflate 压缩的 SSE/NDJSON 流式响应 | 递归 JSON 脱敏、对 JSON/工具结果/流式 JSON payload/文本里内嵌的 JSON 与 XML/HTML 风格凭据字段做保守脱敏（工具结果与结构化输出默认启用；XML/HTML 覆盖敏感元素的标量文本（含命名空间/属性/CDATA）及凭据属性值（敏感属性名、同名标签的 name/id/key/type=password 关联 value/content、敏感元素 value/content/data/text，含自闭合标签与引号内 >；不含空值、普通属性与非凭据命名元素）、urlencoded 表单响应按顶层字段名与值脱敏（凭据字段整值替换，支持编码键名，保留顺序/重复键/空值）、YAML 响应按块映射行与 flow 映射/序列脱敏凭据键（块映射支持引号键/`\uXXXX` 转义键、列表项、单双引号与普通标量、行尾注释及 `|`/`>` 字面量块标量；flow 映射/序列支持单行与多行 `{password: x}`、`[{user: a, token: t}]`、嵌套 flow 集合及跨行缩进 flow 值、引号键/转义键、引号与普通标量、注释/引号内逗号与 `}`、敏感块键拥有的 flow 容器整值替换；敏感键拥有的嵌套块容器（缩进映射/同缩进或缩进序列，含嵌套层级与键行注释）整块折叠为 `key: [REDACTED]`；敏感键下的跨行单/双引号标量（含转义/双写引号与闭合行尾随注释）折叠为带引号 `[REDACTED]` 单行；保留非敏感键与结构；敏感键下的多行 plain 标量连同缩进续行与中间空行折叠为 `key: [REDACTED]`，同级键/文档边界前停止并保留尾部空行；敏感键 `null`/`~`/空单双引号值后带缩进续行或嵌套块的畸形尾整块折叠为 `key: [REDACTED]`（保留行尾注释、缩进与冒号间距，无缩进尾的空值行保持）；闭合后带非注释尾巴的畸形跨行引号丢弃尾部残留，未闭合跨行引号折叠至同级键行/文档边界/EOF）、CSV/TSV 响应按首个非空表头行（跳过 UTF-8 BOM 空行、BOM 紧邻的 `sep=` 指令前导行与 Excel `sep=` 指令前导行并保留原样，优先按 `sep=X` 指令字符 X 识别非逗号分隔符如分号/竖线）的凭据列名整值脱敏后续数据行（支持引号字段、逗号/Tab/指令分隔符、CRLF/LF、空值跳过与幂等；畸形或无表头 CSV 不做列名脱敏）、文本按字符集解码脱敏并保守脱敏文本中内嵌的 JSON 风格引号键值凭据字段（含 text/plain 与 guard_model_output）、SSE/NDJSON 逐 event/line 脱敏（可解析 JSON 按其敏感字段名与递归值结构化脱敏）gzip/deflate（含 raw deflate）压缩的 SSE/NDJSON 按 64 KiB 惰性分片增量解压后逐 event/line 脱敏并流式重压缩（保留 `content-encoding`、移除 `content-length`，单 chunk 解压不会整块物化，超限在 `max_response_bytes` 附近停止；解压失败/截断/尾部多余字节写 `response_not_inspected` 并记 `compressed_stream_decode_failed` 后结束流；压缩流超限 event 始终终止并收尾压缩流；显式 `fail_closed_on_uninspectable=False` 时保持原样透传不检查），并按同一 JSON 字段路径、最近拼接尾部及最近 8 个分片保留有界窗口检测跨事件/跨字段拆分密钥（命中终止流并审计；路径尾部 LRU 上限 256）、响应头按敏感头名整值替换，其余头值按密钥形状与内嵌 JSON/XML 凭据字段保守脱敏、WebSocket 出站文本与可按严格 UTF-8 或带 BOM 的 UTF-16/UTF-32 解码二进制帧逐帧脱敏（UTF-16/UTF-32 保留原 BOM 与字节序回写，UTF-32 BOM 优先于 UTF-16 LE 前缀识别）（JSON 帧按敏感字段名与递归值结构化脱敏），并按同一 JSON 字段路径、最近拼接尾部及最近 8 个分片保留有界窗口检测跨帧/跨字段边界拼出的密钥（默认 close `1008`，已发出的前缀片段不可撤回；路径尾部 LRU 上限 256）；畸形 JSON、不可解码文本、超限响应默认 fail-closed 502，WebSocket 超限/脱敏异常默认 close `1009`/`1011`，并写审计；`SafeToolkit.http_get` 对被上游强制压缩（gzip/x-gzip/deflate，含 raw deflate）的文本/JSON/YAML/CSV 响应在 `max_response_bytes` 内解压后再走同一工具结果 DLP，压缩炸弹与 `br`/多重编码等不支持编码分别以 `response_too_large`/`unsupported_content_encoding` fail-closed；`SafeToolkit.http_get` 响应状态行与头总字节最多 64 KiB、最多 100 个头字段，超出以 `response_headers_too_large` fail-closed |
| 审计 | 经过边界的决定与规则命中 | JSONL 审计记录 `trace_id`、事件、规则、状态码；参数/敏感值先脱敏，POSIX 上审计文件与锁文件权限为 `0600`，新建审计目录为 `0700` |

受信任但必须由部署方保护的资产：应用代码、策略文件、环境变量、审计日志目录。攻击者若能改写这些内容，就不在 `rag-guard` 的防护假设内。

## 攻击者能力假设

- 能向知识库提交任意文本与编码变体，试图通过隐藏容器、Unicode/零宽字符、HTML 注释、Markdown、表格、代码块等绕过检测。
- 能通过检索到的内容影响模型输出，并诱导模型发起越权文件读取或数据外带工具调用。
- 能读取返回给用户的响应，因此响应中不得泄露 API Key、Token 等敏感值。
- 不能直接修改进程代码、策略文件、审计落地或宿主网络配置。

## 范围内已覆盖

- 提示注入与外带模式扫描、隐藏容器与编码检测、文件名/路径/HTTP 参数白名单；1.0.35 起扫描器与输出 DLP 共用逐字符去混淆与去 HTML/Markdown 分隔符视图（最多 8 轮嵌套），575/575 离线对抗性模糊测试覆盖单字符/混合编码、HTML/Markdown 拆分与无 padding/URL-safe Base64。
- ASGI/WSGI 两栈一致的入库扫描、请求压缩解码与有界读取、超限/不可检默认 fail-closed。
- 模型输出、工具结果与 HTTP JSON/文本/YAML/CSV/TSV/urlencoded 表单/SSE/NDJSON 响应及响应头的确定性脱敏（含结构化敏感字段名、工具结果与结构化 JSON 字符串内嵌 JSON/XML 风格凭据字段及 XML/HTML 凭据属性保守脱敏、urlencoded 表单凭据字段整值脱敏、CSV/TSV 凭据列表头感知整值脱敏、文本内嵌 JSON 风格凭据字段保守脱敏、敏感响应头名称整值脱敏与非敏感响应头值内嵌 JSON/XML 凭据字段保守脱敏）、流式 JSON event/line 与 WebSocket JSON 帧的敏感字段名结构化脱敏、ASGI WebSocket 出站文本帧与 UTF-8/UTF-16 BOM 二进制帧脱敏、ASGI WebSocket 入站帧入库扫描与 close `1008` 阻断、WebSocket `websocket.accept` 与拒绝响应头/正文脱敏（拒绝正文超限 413、无法解码/异常 502，均审计）、ASGI 响应 trailers 头脱敏（脱敏异常按 fail-closed 丢弃、拒绝响应丢弃原 trailers）、WebSocket close reason 文本脱敏（默认 123 字节上限与异常 close `1011`）、按 JSON 字段路径、最近拼接尾部及最近 8 个分片的有界跨帧/跨字段拆分密钥检测（路径尾部 LRU 上限 256），SSE/NDJSON 跨 event/line 拆分密钥终止与审计，以及流式/WebSocket 畸形或截断 JSON 的引号键值凭据字段保守脱敏。
- 发布工作流固定 actions 到 commit SHA、构建/测试依赖固定精确版本；GitHub Release 产物附 `SHA256SUMS`。

## 已知限制（必须如实对外说明）

1. **规则不是语义分类器**：确定性规则能稳定拦截已知模式与隐藏承载，但不会理解所有自然语言改写；24 个变体全阻断与 575/575 模糊测试用例通过是离线基线结果，不等于零漏报，也不保证防御所有新型提示注入。字符级去混淆（HTML/百分号/Unicode 转义、全角/零宽、去标签与 Markdown `*`/`` ` ``/`~` 分隔符、嵌套最多 8 轮）只覆盖确定性编码变体，超出轮数的极端嵌套、同形字/组合附加符号、CSS 转义、压缩/加密载荷与语义级改写不在保证内。
2. **不负责鉴权与多租户隔离**：中间件不校验用户身份、不限制 API 权限；生产部署必须在上游加认证、授权与租户隔离。
3. **不是模型安全平台**：不训练/评测模型本体，不做语义意图判别，不替代模型侧 system prompt 加固、输出审核模型或红队流程；它是应用/网关层的一道确定性防线。
4. **非文本内容不脱敏**：图片、音视频、二进制及不在 `scan.include_extensions` 内的内容原样透传；压缩包/二进制本体不解析；不支持或损坏的编码默认 fail-closed，仅在显式配置时透传并留审计；gzip/deflate 压缩 SSE/NDJSON 流默认解压检查，关闭 `fail_closed_on_uninspectable` 会跳过整条压缩流检查。
5. **流式与 WebSocket 边界**：SSE/NDJSON 以单个 event/line 为单位脱敏，可解析 JSON 的 event/line 按敏感字段名结构化脱敏并重序列化为紧凑单行，非 JSON 或无法解析/过深嵌套 JSON 回退为文本密钥形状脱敏，并对 JSON 风格引号键值对保守脱敏敏感字段标量值（支持截断/尾部逗号/裸标量/`\uXXXX` 转义键名；普通自由文本 `password: hunter2` 不生效）；按同一 JSON 字段路径（典型流式 delta 字段；非 JSON 文本按整段）、最近 4096 字符拼接尾部及最近 8 个字符串分片保留已发内容（路径尾部 LRU 上限 256 个路径），下一 event/line 与同一路径、不同字段或前序非 JSON 文本续接出跨边界密钥时记录 `split_secret_across_events` 并终止后续流（响应头与前序 event/line 已发出无法撤回；超过 4096 字符窗口、被最近 8 个分片挤出或超过 256 个路径 LRU 淘汰后的拆分不保证检测）；WebSocket 保护 ASGI 服务端出站文本 `websocket.send` 帧与可按严格 UTF-8 或带 BOM 的 UTF-16/UTF-32 解码的二进制帧（UTF-16/UTF-32 按原 BOM 与字节序回写），JSON 帧按敏感字段名结构化脱敏、非 JSON 帧按文本形状脱敏（JSON 风格但无效/截断/过深嵌套的帧额外保守脱敏引号键值对中的敏感字段标量值，普通自由文本 `password: hunter2` 不生效），并按同一 JSON 字段路径（非 JSON 帧按整段文本）、最近 4096 字符拼接尾部及最近 8 个字符串分片保留已发内容（路径尾部 LRU 上限 256 个路径），检测相邻帧与同路径、不同字段或 JSON/非 JSON 切换后跨边界拼出的密钥，命中时记录 `split_secret_across_frames` 并默认 close `1008`（触发帧及后续消息不转发，但此前已发出的前缀片段无法撤回；超过 4096 字符窗口、被最近 8 个分片或 256 个路径 LRU 淘汰后的极长拆分，以及不透明非 UTF-8/非 UTF-16/非 UTF-32 BOM 二进制帧不做 DLP，；客户端入站 `websocket.receive` 文本帧与可按严格 UTF-8/UTF-16/UTF-32 BOM 解码的二进制帧默认交给入库扫描器检查（命中注入/敏感路径/密钥字面量写 `websocket_inbound_blocked` 并 close `1008`，入站超 `max_request_bytes` close `1009`、扫描异常 close `1011`，`scan_websocket_inbound=False` 可单独关闭，不可解码入站二进制不检查；`sanitize_websocket=False` 只关闭出站 DLP）；ASGI WebSocket `websocket.accept` 与 `websocket.http.response.start` 的头复用响应头 DLP（`Set-Cookie` 等凭据头整值替换，`subprotocol` 保留），拒绝响应正文缓冲后按 UTF-8/UTF-16/UTF-32 BOM 文本与 JSON 凭据字段脱敏并更新 `content-length`（超 `max_response_bytes` 默认 413、无法解码或脱敏异常默认 502 并写 `websocket_message_not_inspected`，fail-open 放行）；ASGI 响应 `http.response.trailers` 头复用响应头 DLP（`source=http_response_header`，脱敏异常记 `reason=trailer_redaction_error` 并默认按 fail-closed 丢弃 trailers，已被中间件替换的拒绝响应不转发原 trailers；WSGI/PEP 3333 无 trailers API），出站 `websocket.close` 的 `reason` 做文本 DLP（`source=websocket_close_reason`，UTF-8 截断到 123 字节，脱敏异常默认 close `1011`）；超限文本/二进制帧默认 close `1009`，脱敏异常默认 close `1011`，超限 event/line 在响应头已发送时无法改成 502，默认终止后续流并写审计，需配合告警。
6. **运维与策略风险**：`disabled_rules`、关闭 `fail_closed_*`、过宽的 host/path 白名单都会降低覆盖；策略文件需评审并随攻击面更新。审计日志内置按大小轮转（`audit_max_bytes` / `audit_backup_count`）与写失败隔离（`audit_failure_policy` / `on_error` 回调），审计路径与 `.lock` 路径拒绝符号链接及 FIFO/设备/目录等非普通文件（不会跟随、写入或轮转，默认按 drop 计数），但外部持久化、集中收集、权限保护与告警后端仍需部署方自行接入。敏感字段与响应头脱敏按归一化名称后缀匹配，非标准命名的凭据字段需配置 `dlp.extra_sensitive_keys`，短值或高误删场景（例如需要透传会话 `Set-Cookie` 的登录路由）应结合业务路径审查；普通自由文本 `password: hunter2` 不触发字段名脱敏，但 `text/*` 响应与 `guard_model_output` 中 JSON 风格引号键值凭据字段会保守脱敏（`guard.redact_text` 仍只做密钥形状/URL 凭据脱敏）；`application/x-www-form-urlencoded` 响应按顶层表单字段脱敏，非敏感响应头值仅做文本密钥形状与保守 JSON 引号键值/XML 元素属性片段脱敏（不解析完整响应头格式，非 JSON/XML 冒号赋值与普通自由文本 `password: hunter2` 不触发），YAML 响应（`application/yaml`、`application/x-yaml`、`text/yaml`、`text/x-yaml`、`+yaml`）按块映射行脱敏凭据键并在 `|`/`>` 字面量块标量中逐行替换内容（空值/`null`/`~`/已脱敏标签跳过，非敏感键与普通文本保留；flow 映射/序列（单行与多行 `{password: x}`、`[{password: x}]`、嵌套 flow 集合及跨行缩进 flow 值）按顶层键脱敏，敏感键拥有的嵌套块容器（缩进映射/同缩进或缩进序列）整块折叠为 `key: [REDACTED]`，敏感键跨行单/双引号标量折叠为带引号 `[REDACTED]` 单行，敏感键多行 plain 标量连同缩进续行与中间空行折叠为单行 `key: [REDACTED]`（同级键/文档边界前停止并保留尾部空行），敏感键 `null`/`~`/空单双引号值后带缩进续行或嵌套块的畸形尾整块折叠为 `key: [REDACTED]`（保留行尾注释、缩进与冒号间距，无缩进尾的空值行保持），闭合后带非注释尾巴的畸形跨行引号丢弃尾部残留，未闭合跨行引号折叠至同级键行/文档边界/EOF；CSV/TSV 仅按首个非空表头行（跳过 UTF-8 BOM 空行、BOM 紧邻的 `sep=` 指令前导行与 Excel `sep=` 指令前导行并保留原样，并按 `sep=X` 指令推断非逗号分隔符）识别凭据列，畸形 CSV、无表头文件、流式 CSV 与非凭据列不整值脱敏（仍做密钥形状/JSON/XML 片段回退））（URL 表单解码后匹配字段名，支持 `%XX` 编码键名与 `dlp.extra_sensitive_keys`，保留字段顺序、重复键、空值与无等号片段，不解析嵌套/二次编码表单值）；工具结果与结构化 JSON 响应/流式 JSON payload 的字符串值额外启用内嵌 JSON/XML 风格凭据字段保守脱敏（JSON 仅匹配引号键名+冒号+标量值，普通自由文本如 `password: hunter2` 不触发；XML 匹配凭据命名且成对闭合元素的标量文本，并保守脱敏开始标签中的凭据属性值：属性名自身敏感、同一标签 `name`/`id`/`key` 为凭据名或 `type="password"` 时脱敏其 `value`/`content`、敏感标签的 `value`/`content`/`data`/`text`；支持命名空间、CDATA、自闭合标签与引号内 `>`，保留引号、空白与非敏感属性，空值、已脱敏标签、普通属性与跨标签嵌套不覆盖；`Guard.redact_data` 默认未开启时与 `Guard.redact_text` 仍只按密钥形状/URL 凭据脱敏）。内置密钥形状覆盖 OpenAI/Anthropic/AWS/GitHub/Slack（含 `xapp-`）/Google OAuth、Stripe（`sk_live_`/`rk_live_`/`whsec_`）、Hugging Face、Groq、npm、PyPI、SendGrid、JWT、Bearer、URL 凭据与 PEM 私钥，其余私有格式用 `dlp.extra_patterns` 扩展。
7. **评测口径边界**：仓库红队评测基于离线本地 3B–14B 模型（样本量 n=30/10），真实 HTTP 压测是单机 loopback 微基准，不代表生产 SLA 或所有线上模型表现；统计结论仅对应已记录的实验设置。
8. **供应链边界**：Python 运行时、应用依赖、策略文件与发布产物仍需持续打补丁和校验；`rag-guard` 自身零运行时依赖，但不能消除宿主环境的供应链风险。

## 部署清单

- 保持 `fail_closed_on_uninspectable*` / `fail_closed_on_oversize` 默认开启，关闭时必须有审计与告警闭环。
- 用最小 allowlist 配置路径与 HTTP 白名单，并先用正常知识库与业务响应跑一遍误报评估。
- 运行 `python scripts/quickstart_rag_guard.py` 与 `python scripts/integration_case.py` 做接入前后核对。
- 监控审计事件：`ingest_blocked`、`ingest_not_inspected`、`response_not_inspected`、`dlp_redaction`、`tool_call`。
- 若使用外层压缩代理，优先把中间件放在压缩层内侧或关闭代理压缩；中间件已能增量检查 gzip/deflate 压缩 SSE/NDJSON，但外层代理再压缩会形成不支持的编码或不透明的二次压缩。
- 与认证授权、最小权限运行、受限网络出口、模型侧提示词加固叠加使用。

## 关联材料

- 5 分钟演示：`python scripts/quickstart_rag_guard.py`
- 接入前后对比：`docs/INTEGRATION_CASE.md`、`docs/integration_case.json`
- 完整接入与策略说明：`docs/rag_guard.md`
- 对抗性模糊测试：`docs/RAG_GUARD_FUZZING.md`、`docs/rag_guard_fuzz.json`
- 真实服务验收与压测：`docs/rag_guard_benchmark.json`