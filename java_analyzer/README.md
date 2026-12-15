# java_analyzer

Java 层静态分析模块：扫描 APK / framework jar / Mainline JAR，输出组件权限清单、Java AIDL 接口清单，并导出全量 DEX 特征库 `dex_index.db`（供 `diff_analyzer` 与跨固件全量分析使用）。

---

## 构建与运行

```bash
cd java_analyzer
./gradlew shadowJar      # 产物 build/libs/analyzer-1.0.0-all.jar
./analyzer.sh <workspace_dir> [--components] [--aidl] [--dex-export] [--ignore-registered]
```

也可以只构建：

```bash
./analyzer.sh --build
```

JVM 默认 `-XX:MaxRAMPercentage=50.0`（分配当前设备内存的 50%），可用 `JAVA_OPTS` 覆盖：

```bash
JAVA_OPTS="-Xmx8g" ./analyzer.sh <workspace_dir>
```

| 参数 | 说明 |
|------|------|
| `<workspace_dir>` | collector 产出的 dump 目录 |
| `--components` | 仅运行组件权限分析 |
| `--aidl` | 仅运行 Java AIDL 接口搜索 |
| `--dex-export` | 导出全量 DEX 特征库 `<workspace>/dex_index.db`（SQLite） |
| `--ignore-registered` | 不按 `service_list.txt` 过滤，输出全部 AIDL 接口 |
| 默认 | 运行 `--components` + `--aidl` |

AIDL 实现类统一输出底层真实原生字节码类名（Raw Class Name，如 `$1`），避免 JADX 的 `AnonymousClass` 反混淆重命名，保证与 Frida、Xposed 及 Java 反射环境兼容。

---

## 组件权限分析

扫描 `packages/` 下的 APK，解码 AndroidManifest.xml，识别导出的 activity / service / provider / receiver 及其权限保护级别。

| 输出 | 说明 |
|------|------|
| `all_comp.json` | 全量组件清单（含 `exported`、`enabled` 字段，导出/非导出、启用/禁用组件均收录；包名、组件、定义权限、声明权限、protected-broadcast）；APK 路径为相对 workspace root 的相对路径 |
| `accessible_comp.json` | 问题组件清单（仅针对已导出且 `enabled != false` 的组件），按组件类型（activity / service / provider / receiver）分组，每条含 `type` 字段标记 `undefined`（权限未定义）或 `unprivileged`（保护级别不足） |

```json
// all_comp.json
{
  "package": "com.example.app",
  "filename": "packages/com.example.app/base.apk",
  "components": [
    { "name": "com.example.app.MainActivity", "type": "activity", "exported": true, "permission": "" },
    { "name": "com.example.app.InternalService", "type": "service", "exported": false, "permission": "" },
    { "name": "com.example.app.DataProvider", "type": "provider", "exported": true, "permission": "com.example.app.READ_DATA" }
  ],
  "defined_permissions": [
    { "name": "com.example.app.READ_DATA", "protectionLevel": "normal" }
  ],
  "uses_permissions": ["android.permission.INTERNET"],
  "protected_broadcasts": []
}
```

```json
// accessible_comp.json
{
  "activity": [
    { "type": "unprivileged", "name": "com.example.app/.MainActivity", "permission": "" }
  ],
  "provider": [
    { "type": "undefined", "name": "com.example.app/.DataProvider", "writePermission": "",
      "readPermission": "", "permission": "com.example.app.READ_DATA", "path_permission": [] }
  ],
  "service": [],
  "receiver": []
}
```

### 保护级别判定

`PROTECTION_FLAG`：`signature`(0x2)、`system`(0x10)、`privileged`(0x20)、`internal`(0x40)、`preinstalled`(0x4000) 视为 privileged；`normal`(0)、`dangerous`(0x1) 不予保护。支持组合名（`signature|privileged`）与十进制/十六进制整数。

导出且带 `BROWSABLE` 的 activity 会额外提取 deeplink（actions / categories / data：scheme、host、port、path、pathPrefix、pathPattern、mimeType）。

`enabled="false"` 的组件仍保留在 `all_comp.json`，但不计入 `accessible_comp.json`。

---

## Java AIDL 接口搜索

加载 `packages/android/` 下的 framework jar/apk 以及 `apex/*/javalib/` 下的 Mainline 模块核心 JAR 包（自动识别并跳过软链接/替身以防重复反编译），识别 AIDL 接口（Default + Stub + Stub.Proxy 三件套），沿父类链 BFS 查找实现类并提取方法签名，支持间接继承。

| 输出 | 说明 |
|------|------|
| `service_aidl.txt` | 每个接口一行 `接口名 [实现类] [service=服务名]`，后跟方法签名；存在 `accessible_services.txt` 时追加 `[accessible=1\|0\|unknown]` |
| `accessible_service_aidl.txt` | 仅 `accessible=1` 的接口子集（包含 `[service=服务名]`，无 accessible 标记） |

```text
# service_aidl.txt
android.app.ILocaleManager [com.android.server.locales.LocaleManagerService.LocaleManagerBinderService] [service=locale] [accessible=1]
android.os.IRecoverySystem [com.android.server.recoverysystem.RecoverySystemService] [service=recovery] [accessible=0]

# accessible_service_aidl.txt
android.app.ILocaleManager [com.android.server.locales.LocaleManagerService.LocaleManagerBinderService] [service=locale]
android.app.ILocaleManager.getApplicationLocales(java.lang.String, int):android.os.LocaleList
```

`accessible_services.txt` 以服务名记录，分析时通过 `service_list.txt` 的“服务名 → descriptor”映射回 AIDL 接口并记录对应服务名。

---

## DEX 特征库导出（DexExport）

- 入口：`net.wrlu.android.ase.dexexport.DexExportMain`（或 `./analyzer.sh <workspace_dir> --dex-export` / `./run.sh <workspace_dir> --dex-export`）
- 产物：`<workspace_dir>/dex_index.db`（单文件 SQLite 数据库，原子落盘）
- 扫描范围：`packages/**/*.apk`、`packages/**/*.jar`、`apex/*/javalib/*.jar`（跳过软链接与 `auto_generated_rro_product`），逐容器流式处理
- 表结构（指纹列统一为完整 20 字节 SHA-1 `BLOB`）：
  - `meta`：库元信息（`schema_version=3`、`hash_algorithm=sha1_blob`、统计数、生成时间）
  - `containers`：容器路径、包/模块名、类型（`apk`/`framework_jar`/`apex_jar`）、SHA256、DEX 数与类数
  - `symbols`：跨类调用目标符号字典表（`id` ↔ `desc`）
  - `classes`：全量类描述符、父类、接口、访问标志、混淆标记、方法/字段数、`exact_hash`（含方法与字段指纹）、`fuzzy_hash`（全混淆无关）、`string_hash`
  - `methods`：逐方法 `exact_body_hash`、`insn_count` 与 `simhash`（16B 128-bit 归一化指令 SimHash，支撑方法级与类级连续相似度）
  - `fields`：逐非 synthetic 字段 `name`、`type_desc`、`access_flags` 与 `value_hash`（同时覆盖编译期字面量 `initialValue` 与 `<clinit>`/`<init>` 对象引用初始化追踪：`<clinit>` 支持跨同类静态辅助方法追踪至深度 3，含 `initWhiteList()` 副作用填充与 `buildWhiteList()` 返回值赋值；`<init>` 按构造函数独立追踪、忽略纯参数透传 `iput <arg>` 并跨重载去重）
  - `class_strings`：高区分度字符串常量（长度 `>= 6` 且非纯数字）倒排哈希表（含 `idx_strings_class` 与 `idx_strings_hash` 索引）
  - `call_edges`：类级跨类调用边 `(caller_class_id, callee_sym_id)`（排除自环与标准库）
  - `method_call_edges`：方法级类内、内部类→外部类及非标准库父类调用边 `(class_id, caller_key, callee_class, callee_key)`（包含经折叠 Lambda/合成方法触发的调用，供 `diff_analyzer` 反向传播至入口方法）
  - `jsb_methods`：标注 `@android.webkit.JavascriptInterface` 的方法表 `(class_id, name, proto)`（仅追踪注解标签本身，与方法体代码指纹独立）
- 指纹引擎（`DexFingerprint`）：过滤 `nop` / 寄存器间 `move*`、归并 DEX 指令宽度变体、归一化合成符号、匿名内部类编号（`$<digits>` → `$#ANON`，消除 `$1 → $2` 平移噪音）与非标准库 R8 短混淆符号、将 Android 资源 ID 归一化为 `#RES`；将所有 `lambda$` / `access$` / `-$$Nest$` / `$$ExternalSynthetic*` 合成方法与 Lambda 类递归折叠进其调用宿主方法的 `exact_body_hash` 与 `simhash`（不单独作为类/方法输出）。
- Python 查询工具类：[common/dex_db.py](../common/dex_db.py) 中的 `DexIndexDB` 提供免 SQL 查询接口（支持按类名/包/哈希/字符串倒排/调用图检索）：

```python
from common.dex_db import DexIndexDB, fetch_page

with DexIndexDB("<workspace_dir>") as idx:
    cls = idx.get_class("com.android.server.wm.ActivityTaskManagerService")
    methods = idx.get_methods(cls["id"])
    hits = fetch_page(idx.find_classes_by_string, page=1, page_size=20, text="android.permission.DUMP")
    callers = fetch_page(idx.get_callers, page=1, page_size=50, class_name=cls["desc"])
    # 返回 {"items": [...], "page": 1, "page_size": 50, "offset": 0, "has_more": ..., "next_offset": ...}
```

所有列表与反查接口（`list_containers`/`list_packages`/`list_classes`/`get_classes`/`find_classes_by_*`/`find_subclasses`/`get_methods`/`get_fields`/`get_class_string_hashes`/`get_callees`/`get_callers`/`get_method_call_edges`/`list_jsb_methods`）均可直接搭配 `fetch_page()` 分页遍历。

---

## 相关文档

- [ASE 主 README](../README.md)
- [collector](../collector/README.md)
- [diff_analyzer](../diff_analyzer/README.md)
