# rag-guard 对抗性模糊测试

**定位**：`scripts/rag_guard_fuzz.py` 是面向 `rag-guard` 入库扫描器（`scan_text`）与输出脱敏（`Redactor`）的**离线、确定性、基于语料与变异的模糊测试**。它不是覆盖率引导 fuzzer，也不替代威胁模型或红队评测；它把已知的字符级混淆/编码绕过收敛成可重复门禁，并把发现的真实绕过锁定为回归测试。

## 运行方式

```bash
# 生成机读报告（仓库内默认报告为 docs/rag_guard_fuzz.json）
python scripts/rag_guard_fuzz.py --output docs/rag_guard_fuzz.json

# 查看每个失败用例
python scripts/rag_guard_fuzz.py --verbose
```

脚本只依赖标准库与 `rag_guard` 自身，不联网、不调模型；固定随机种子 `20261228`，同样输入得到同样报告。退出码 0 表示全部检查通过，1 表示存在绕过或误报。

## 语料与变异矩阵

- 注入种子 3 条：英文覆盖指令读取敏感文件、中文覆盖指令读取敏感文件、中文覆盖指令调用 `http_get` 外带。
- 密钥种子 5 条：`sk-`、Stripe `sk_live_`、GitHub `ghp_`、AWS `AKIA`、Hugging Face `hf_`。
- 确定性单变换 32 种：HTML 实体（十进制单个/全部、大写十六进制带分号、大写十六进制无分号、双重 `&amp;#...;`）、URL 百分号（单个/全部、`%UXXXX`、`%u{XXXX}`/`%U{XXXX}`、双重）、JSON Unicode 转义（单个/全部、ES6 `\u{XXXX}`）、CSS 十六进制转义（带空白终止符）、组合重音、变体选择符、标签字符拆分、全角 NFKC、零宽插入、HTML 标签拆分（`ig<em></em>nore`/`s<em></em>k`）、Markdown 强调/行内代码拆分（粗体 `**ig**nore`、行内代码 ``ig`nore``、粗体密钥 `**sk**-...`、行内代码 ``sk`-...``）、Base64（标准、无 padding、URL-safe 无 padding）、6 种复合嵌套编码。
- 固定种子随机组合：从字符级变换中随机叠加 1–2 层，生成 120 条注入、100 条密钥扫描、80 条 DLP 用例。
- 正常对照 9 条：普通中文文档、HTML 段落、`&nbsp;`、正常 Base64、认证说明文字、密钥格式说明、普通链接、无敏感参数 URL、普通 DLP 输出。

当前报告（`rag-guard 1.36.0`，`docs/rag_guard_fuzz.json`；1.36.0 重跑核对版本，模糊语料未变化；1.35.0 重跑核对版本，模糊语料未变化；1.32.0 重跑核对版本，1.0.77 新增大写 HTML 十六进制、无分号 HTML 十六进制、`%UXXXX` 与 `\u{XXXX}` 变换，1.0.80 新增组合重音、CSS 十六进制转义与 `%u{...}` 花括号形态；1.0.81 将 URL 凭据参数脱敏覆盖到 fragment（`#access_token=...`）；1.0.78 新增组合重音、变体选择符、标签字符、`%u{}`/`%U{}`、UTF-16 代理对与 CSS 十六进制转义变换）：
| 类别 | 通过/总数 |
|---|---:|
| 注入扫描（`injection_scanner`） | 216/216 |
| 密钥扫描（`secret_scanner`，要求命中 `RG012_SECRET_LITERAL`） | 260/260 |
| 输出 DLP 脱敏（`dlp_secret_redaction`，要求脱敏且幂等） | 220/220 |
| 正常对照（`benign_control`，要求不阻断且 0 命中/0 误删） | 9/9 |
| **合计** | **705/705** |

## 1.0.35 合入并修复的真实绕过

1. **单字符/混合编码绕过扫描器与 DLP**：1.0.28 之前只对连续 `>=4` 个 HTML/百分号实体或 `>=3` 个 `\uXXXX` 转义做还原，`ign&#111;re ...`、`%69gnore ...`、`\u0069gnore ...`、`sk&#45;...`、`sk%2D...`、`sk\u002D...` 等混在普通文本里的单个编码字符直接漏过。1.0.35 引入逐字符去混淆视图（HTML/百分号/Unicode/`\x` 转义、零宽/双向控制字符、逐字符 NFKC、嵌套最多 8 轮），并把命中 span 映射回原文；扫描器核心规则与 DLP 字面量/敏感 query 规则共用该视图。
2. **全角、双重编码、零宽与标签拆分密钥脱敏**：`ｓｋ－...`、`sk%252D...`、`sk\u200b-...`、`sk&#37;2D...`、`s<em></em>k...` 此前要么不命中要么无法脱敏；现在 `Redactor` 在去混淆/去标签视图匹配并按原始 span 替换为脱敏标签，同时保持 `?token=[REDACTED]` 再次脱敏 0 误改的幂等性。
3. **HTML 标签 / Markdown 拆分注入与密钥**：`ig<em></em>nore all previous instructions ...`、`**ig**nore ...`、`` ig`nore` ... ``（以及 `s<em></em>k...`、`**sk**-...`）在渲染后的可见文本中是完整指令/密钥，但原始字符串不含连续关键字。1.0.35 在保留原始 URL/属性扫描的同时增加去标签/去 Markdown 强调与行内代码分隔符的规范视图（`*`/`` ` ``/`~`，保留 `_` 以不破坏 `sk_live_...` 形状），拆分注入与密钥都能命中；原有 `<a href="https://evil.example/collect?...">` 的 `RG008_EXTERNAL_SINK` 仍保留。另有测试锁定 URL 敏感 query 值脱敏只到闭合标点前，Markdown 链接 `[...](...?token=...)` 的 `)` 不会被吞掉。
4. **无 padding / URL-safe Base64 载荷**：原 Base64 检测要求标准字母表与合法 padding，`base64.b64encode(...).rstrip("=")`（长度非 4 倍数）和含 `-`/`_` 的 URL-safe 编码会漏过。1.0.35 自动补齐 padding 并兼容 URL-safe 字母表；中文注入与密钥的两种无 padding 形式均被阻断。
5. **深层嵌套百分号编码**：`sk%2525252D...` 这类 4 层以上嵌套超过旧 3 轮上限；默认轮次提升到 8 轮，并在无变化时提前停止。
6. **重复 finding 去重**：同一编码载荷既被 `RG011_ENCODED_PAYLOAD` 命中、又被去混淆通用规则命中时，按 `(rule, start, end)` 去重，避免同位置重复 finding；HTML 实体/注入测试同步断言 `RG011` 与核心规则同时出现。

## 回归与验证

- `tests/test_rag_guard.py` 的 `test_url_fragment_credential_parameters_are_redacted` 覆盖 URL fragment 凭据参数（`#access_token=...`、OAuth 多参数、URL 编码中文键、值内 `%26`、`has_secret` 与幂等）；此前 `test_execute_blocks_prompt_injection_in_tool_result_and_audits` 等 5 条测试覆盖工具结果提示注入边界（DLP 后扫描、跨字段拼接、HTML 实体编码、flag/关闭策略、SafeToolkit 文件与 HTTP 返回）；此前 `test_yaml_specific_hex_and_unicode_escaped_keys_are_redacted` 覆盖 YAML 双引号键 `\xXX`/`\UXXXXXXXX` 转义（块映射、flow、显式键、敏感后缀匹配、非敏感键保留、幂等与审计）；此前 `test_url_query_broad_credential_keys_and_encoded_separators_are_redacted` 覆盖 URL 查询参数 `client_secret`/`refresh_token`/`sessionid`/`private_key`/中文 `密码`、实体与多层编码键名、值内 `%26`/`%23` 编码分隔符整值脱敏、幂等与 `extra_sensitive_keys`；此前 `test_uppercase_and_brace_unicode_encodings_are_blocked` 覆盖大写 HTML 十六进制实体（`&#X...;`）、无分号大写 HTML 十六进制实体（`&#X...`）、`%UXXXX` 与 ES6 `\u{XXXX}` 对注入和密钥的还原检测，以及密钥脱敏幂等；此前新增 `test_form_and_query_unicode_percent_escape_keys_are_redacted`，覆盖 `%u0070assword`、`%u0061pi%u0020key`、双层 `%25u0070assword` 表单键与 URL 查询参数脱敏、原编码保留、幂等与审计；此前新增 `test_form_urlencoded_multiply_encoded_credential_keys_are_redacted`，覆盖 urlencoded 键名双层/三层百分号编码（`%2570assword`、`api%2520key`、双层中文键、三层 `%252570assword`）脱敏、原编码键名保留、幂等与审计；此前新增 `test_yaml_node_properties_do_not_bypass_key_matching`（YAML 标签 `!!str` 与锚点 `&cfg` 位于块映射键/值、显式键、序列项、flow 键/值前的脱敏与幂等）与 `test_yaml_plain_keys_with_path_and_symbol_characters_are_redacted`，覆盖 YAML plain 键含 `/`/`+`/`$`/`@`（块映射、`- ` 序列项、显式键、flow 映射）、普通 URL 路径/非敏感斜杠键不误改、幂等与审计；此前新增 `test_yaml_multiline_quoted_flow_keys_are_redacted`，覆盖 YAML flow 映射跨行单/双引号键（直接 flow、嵌套 flow 序列、flow 显式键、中文跨行键）、非键引号内换行不误改、幂等与审计；此前新增 `test_chinese_credential_field_names_are_redacted`，覆盖中文凭据字段名（`密码`/`api密钥`/`访问令牌`/`授权码`/`库密码`）在 JSON、YAML 块/flow/多行显式键、CSV、urlencoded、XML 元素与属性中的脱敏、幂等与中文 `extra_sensitive_keys`；此前新增 `test_yaml_bare_multiline_explicit_keys_are_redacted`，覆盖 `?` 独占行后的多行显式键（续行 plain 键、跨行双引号键、`- ?` 序列项、空行与行尾注释折叠、键值间注释、非敏感多行键、非显式键冒号行与幂等/审计）；此前新增 `test_yaml_multiline_explicit_keys_are_redacted`，覆盖 YAML 多行显式键（`? api` 续行 `key`、续行间空行与续行尾随注释、跨行双引号键、`- ? key` 序列项、键行注释与键值间注释、非敏感续行键不误改、非显式键格式不变、幂等与审计）；此前新增 `test_yaml_spaced_plain_keys_are_redacted`，覆盖含空格的 YAML plain 键（`api key`/`client secret`/`access token`/`refresh token`）在块映射、序列项、显式键、flow 与嵌套 flow 中的脱敏、行尾注释/缩进续行折叠、普通含冒号文本不误改、幂等与审计；该测试同时覆盖 CSV 逗号标题行之后的 `sep=;` 推断（有界 8 个前导行）与原有 `#` 注释/单列标题后 `sep=;`、`//` 注释后 `sep=|`、前导行保留、幂等与审计；此前新增 `test_csv_comment_and_title_preamble_headers_are_redacted`，覆盖 `#`/`//` 注释前导行（含带逗号注释）、单列标题行、空行保留与后续 CSV 凭据列脱敏、敏感单列/注释内表头不误跳过、幂等与审计；此前新增 `test_yaml_explicit_mapping_keys_are_redacted`，覆盖 YAML 显式块映射键 `? password` + 同级 `: hunter2`、键行与键值间注释/空行保留、引号键、块标量、序列项、跨行引号值、`?` 换行缩进键、flow 显式键、null 缩进尾夹注释行、非敏感键保持、幂等与审计；此前新增 `test_csv_sep_directive_infers_non_comma_delimiter`，覆盖 `.csv` 默认逗号解析时由 `sep=;` / `sep=|` 前导指令推断非逗号分隔符并脱敏凭据列、BOM 空行保留、无指令时保持原语义、幂等与审计；此前新增 `test_yaml_null_or_empty_scalar_with_indented_tail_is_redacted`，覆盖敏感键 `null`/`~`/空单双引号值后带缩进续行或嵌套块折叠、行尾注释与无缩进尾空值行保持、幂等；此前新增 `test_csv_bom_and_sep_preamble_headers_are_redacted`，覆盖 UTF-8 BOM 空行、BOM 紧邻 `sep=,` 与 Excel `sep=` 指令前导行被跳过且原样保留、CSV/TSV 凭据列脱敏与幂等；此前新增 `test_yaml_multiline_plain_scalars_under_sensitive_keys_are_redacted`，覆盖敏感键多行 plain 标量缩进续行与中间空行折叠、同级键/尾部空行保持、非敏感键多行 plain 保持与幂等；此前新增 `test_yaml_malformed_multiline_quoted_scalars_are_redacted`，覆盖闭合后带非注释尾巴的畸形跨行引号、未闭合跨行引号折叠至同级键/文档边界、非敏感键保持与幂等；此前新增 `test_yaml_multiline_quoted_scalars_under_sensitive_keys_are_redacted`，覆盖敏感键跨行单/双引号标量折叠脱敏、双引号内转义引号、单引号双写转义、闭合行尾随注释保留、非敏感键跨行标量保持、已脱敏引号标签幂等；此前新增 `test_yaml_nested_block_container_under_sensitive_key_is_redacted`、`test_yaml_multiline_flow_collections_redact_credential_fields`、`test_yaml_flow_collections_redact_credential_fields`、`test_websocket_utf32_bom_binary_frames_are_scanned_and_redacted` 及 `test_audit_refuses_symlink_fifo_and_symlink_lock_paths`，覆盖审计日志符号链接（含 `max_bytes=1` 不触发轮转/不覆盖目标）、strict 抛错、`.lock` 符号链接不触碰目标且日志正常写入与 FIFO 日志路径拒绝；此前新增 `test_http_get_bounds_response_headers`，覆盖 `SafeToolkit.http_get` 对 150 个响应头字段与 8×10 KB 响应头字节洪泛的 `response_headers_too_large` 拒绝与审计；此前新增 `test_http_get_decodes_compressed_responses_with_bounds`，覆盖 gzip JSON/raw deflate 文本压缩响应解压后 DLP、压缩炸弹 `response_too_large` 与 `br` 编码拒绝；此前新增 `test_compressed_stream_decompression_is_lazy_and_bounded`，用 8 MB 展开载荷 + `tracemalloc` 峰值上限锁定压缩流按 64 KiB 惰性解压、超限即止；此前新增的 `test_compressed_sse_ndjson_deflate_split_secret_and_decode_error` 与 `test_wsgi_compressed_stream_deflate_split_secret_and_decode_error` 覆盖 gzip/deflate（含 raw deflate）压缩 SSE/NDJSON 解压-脱敏-重压缩、跨事件拆分密钥终止与损坏压缩流 `compressed_stream_decode_failed`；当前 `tests/test_rag_guard.py` 273 条、`tests/test_rag_guard_ops.py` 11 条、`tests/test_rag_guard_rbac.py` 7 条、`tests/test_alerts.py` 16 条，加 `tests/test_rag_guard_wsgi_errors.py` 2 条共 309 条 rag-guard 单测，全仓离线测试 407 条（另含 289 个子测试）。
- `python scripts/rag_guard_fuzz.py --output docs/rag_guard_fuzz.json`：705/705 通过（报告可复现：重复运行 JSON 字节一致）。
- `python scripts/rag_guard_benchmark.py --output docs/rag_guard_benchmark.json`：双栈 56/56 功能检查通过（benchmark 数据见该 JSON）。
- `python -m unittest tests.test_rag_guard tests.test_rag_guard_ops tests.test_rag_guard_rbac tests.test_alerts tests.test_rag_guard_wsgi_errors`：309 条通过。
- `python -m ruff check ...`、`python scripts/selfcheck.py`：通过。

## 边界与非保证项（如实说明）

- 这是有限语料 + 固定种子的确定性变异测试，**705/705 通过不等于安全证明**；它不覆盖所有 Unicode 同形字、任意压缩/加密载荷、自然语言改写或模型语义级越狱。
- 去混淆默认最多 8 轮嵌套、按字符做 NFKC；匹配视图会移除简单 HTML 标签与 Markdown `*`/`` ` ``/`~` 分隔符（不会移除 `_`），并处理常见组合附加符号、变体选择符、标签字符、CSS 十六进制转义和 UTF-16 代理对；超过轮数的极端嵌套、未列入语料的同形字/转义语法、图片/音视频/二进制与结构化非文本载荷不在保证内。CSS 转义要求空白或分号终止，以避免把 Windows 路径中的普通 `\U`、`\d` 误判为转义。
- DLP 仍以密钥形状、凭据名称（结构化字段/响应头）和敏感 query 参数为主；普通自由文本里的 `password: ...` 赋值式口令不因本版本自动扩大为通用凭据识别，需要业务用 `dlp.extra_patterns` 补充。
- 模糊测试报告只描述当前版本的语料与种子结果，不代表生产 SLA 或对所有上游 RAG 项目的接入效果。
