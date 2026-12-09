# Android Framework Attack Surface Explorer (ASE) 架构文档

## 1. 系统定位与核心目标

**Android Framework Attack Surface Explorer (ASE)** 是一套面向 Android 固件与系统框架的攻击面测绘、跨版本增量差异分析与动态验证工具链，覆盖：

1. **固件采集与实机可达性测绘**：在**不要求设备 root** 的前提下，拉取 APK、APEX、各分区原生二进制、SELinux 与权限元数据，并结合设备端普通沙箱探针获取真实的低权限服务可达性基准；
2. **Java / Native 双栈静态分析**：分别解析应用组件权限、Java AIDL 实现与 Native ELF Binder 服务端；
3. **盲区对账**：将实机可达服务与静态分析结果求差集，暴露未匹配到标准 AIDL 的高价值盲区服务；
4. **双固件增量差异与相似度分析**：对比两个 ASE dump 的包、组件、权限、Binder 接口、APEX 模块，基于 `dex_index.db` 离线完成 DEX 方法体级指纹、调用图传播与类/包级相似度量化，并结合两层 APK 资源相似度分析区分代码变动与资源变动；
5. **动态 PoC 验证与交互检索**：在隔离进程中快速编译执行 Java/DEX 验证脚本，并提供类 gdb 风格的本地 dump 交互检索工具。

---

## 2. 总体架构与核心工作流

```mermaid
flowchart TD
    Device["Android 设备 (adb, 非 root 友好)"]

    subgraph Phase1["Phase 1: 采集与实机探测"]
        Collector["collector/collect.py"]
        ASEApk["AttackSurfaceExplorer APK\n(BinderProber + DataProvider)"]
    end

    subgraph Workspace["ASE Workspace (固件 Dump 与分析产物)"]
        Raw["packages/ · apex/ · system|vendor|.../\nservice_list.txt · permissions/ · accessible_services.txt"]
        StaticOut["all_comp.json · accessible_comp.json\nservice_aidl.txt · native_aidl.txt\naccessible_*_aidl.txt"]
        PostOut["unresolved_accessible_services.txt"]
        DiffOut["diff.json (schema v5)"]
    end

    subgraph Phase2["Phase 2: 静态分析"]
        JavaAn["java_analyzer\n(JADX + dexlib2 + DexExport)"]
        NativeAn["native_analyzer\n(ELF + c++filt)"]
    end

    subgraph Phase3["Phase 3: 盲区对账"]
        PostAn["post_analyzer"]
    end

    subgraph Phase4["Phase 4: 增量差异 / 动态验证 / 检索"]
        DiffAn["diff_analyzer\n(diff.py + resource_similarity.py)"]
        Runner["AttackSurfaceExplorer/runner.py\n(:runner 隔离进程)"]
        Shell["ase_shell/ase_shell.py"]
    end

    Device <--> Collector
    Collector -->|按需构建/安装 & content query| ASEApk
    ASEApk -->|accessible_services.txt| Raw
    Collector -->|dump 固件与元数据| Raw

    Raw --> JavaAn
    Raw --> NativeAn
    JavaAn --> StaticOut
    NativeAn --> StaticOut

    Raw --> PostAn
    StaticOut --> PostAn
    PostAn --> PostOut

    Raw --> DiffAn
    StaticOut --> DiffAn
    DiffAn --> DiffOut

    PostOut -.->|高价值目标| Runner
    StaticOut -.-> Runner
    Runner -->|动态 DEX + HiddenApiBypass| Device

    Raw --> Shell
    StaticOut --> Shell
```

### 四条主要工作流

| 工作流 | 入口 | 链路 | 适用场景 |
|---|---|---|---|
| **全量采集与分析** | `./run.sh <workspace>` | `collector` → `java_analyzer` → `native_analyzer` → `post_analyzer` → `--dex-export` | 新设备/新固件首次建档 |
| **离线重分析** | `./run.sh <workspace> --analyze-only` | `java_analyzer` → `native_analyzer` → `post_analyzer` | 无需设备，分析器升级后重跑 |
| **双固件差异分析** | `python3 diff_analyzer/diff.py <base> <cand>` | `dex_index.db` 强校验 → 静态 diff → SQLite 类/方法/包相似度 → 两层资源相似度 → `diff.json` | 月度补丁/跨版本攻击面增量审计 |
| **动态验证 & 交互检索** | `AttackSurfaceExplorer/runner.py`、`ase_shell/ase_shell.py` | 本地秒级编译 DEX 推送执行 / 本地 REPL 查询 | 盲区服务实测、包与服务快速检索 |

---

## 3. Workspace 数据契约

所有模块通过统一的 `<workspace>` 目录解耦，各阶段产物的生产与消费关系如下：

| 层次 | 产物 | 生产者 | 主要消费者 | 语义说明 |
|---|---|---|---|---|
| **采集层** | `packages/<pkg>/*.apk`、`package_index.csv` | `collector` | `java_analyzer`、`diff_analyzer`、`ase_shell` | 应用包与 UID 索引 |
| **采集层** | `apex/`、`apex_index.csv` | `collector` | `java_analyzer`、`native_analyzer`、`diff_analyzer` | Mainline APEX 模块与挂载索引 |
| **采集层** | `system/`、`vendor/`、`product/` 等分区文件 | `collector` | `native_analyzer` | ELF 二进制与共享库 |
| **采集层** | `permissions/permissions.txt`、`selinux/`、`init/` | `collector` | `diff_analyzer`、`ase_shell` | 权限定义、SELinux 与启动配置 |
| **采集层** | `service_list.txt`、`accessible_services.txt` | `collector` + `BinderProber` | `java_analyzer`、`native_analyzer`、`post_analyzer`、`diff_analyzer`、`ase_shell` | 已注册服务表与普通沙箱实机可达性基准 |
| **静态层** | `all_comp.json` | `java_analyzer` | `diff_analyzer`、`ase_shell` | 全量组件清单（含 `exported`、`enabled`、权限、intent-filter、path-permission） |
| **静态层** | `accessible_comp.json` | `java_analyzer` | `diff_analyzer`、`ase_shell` | 弱权限可达组件子集（仅 `exported=true` 且 `enabled!=false`） |
| **静态层** | `service_aidl.txt`、`accessible_service_aidl.txt` | `java_analyzer` | `native_analyzer`、`post_analyzer`、`diff_analyzer`、`ase_shell` | Java AIDL 接口、实现类（raw class name）与方法签名 |
| **静态层** | `native_aidl.txt`、`accessible_native_aidl.txt` | `native_analyzer` | `post_analyzer`、`diff_analyzer`、`ase_shell` | Native AIDL 接口、`.so`、backend、`onTransact` 与还原的方法签名 |
| **索引层** | `dex_index.db`（SQLite） | `java_analyzer`（`DexExportMain`） | `diff_analyzer` / 全量 Class Diff / SCA / 调用图查询 | 单固件全量 DEX 离线特征库（容器、类、逐方法指纹与指令数、字符串倒排、类级调用边） |
| **对账层** | `unresolved_accessible_services.txt` | `post_analyzer` | 人工审计 / `runner.py` | 实机可达但未匹配到 Java/Native AIDL 的盲区服务 |
| **差异层** | `diff.json`（`schema_version: 5`）、`dex_diff.db`、`resource_diff.db`、`system_config.diff` | `diff_analyzer` | 下游漏洞扫描器 / Agent / 人工审计 | **契约分工**：`diff.json` 专注攻击面差异（所有可能跨进程/跨边界的入口与暴露面，不限于三方应用可达）；`dex_diff.db` 承载全量代码级类/方法/字段/内部类明细；`resource_diff.db` 承载逐文件资源与 XML 差异；`system_config.diff` 承载系统文本/属性/Flag/XML 配置标准 unified diff |

---

## 4. 核心模块架构详解

### 4.1 编排入口：`run.sh` / `run.bat`
- 统一串联采集与各分析阶段（Windows 提供同参数的 `run.bat`），支持 `--collect-only`（自动附带 `--skip-probe`）、`--analyze-only`、`--probe-only`（仅重跑依赖可达服务的阶段）、`--dex-export` 以及各阶段跳过开关。
- 自动检测 adb 设备、按需触发 `java_analyzer` JAR 构建，保证开箱即用。

### 4.2 采集与探测：`collector`
- **固件采集（`collect.py`）**：通过 `adb` 拉取包、APEX、各分区二进制、init、SELinux、权限及运行态元数据；对非 root 设备自动容错跳过无权限路径，并记录完整 `adb pull` 错误详情；支持 `-s`/`-3`/`--apex-only`/`--probe-only`。
- **APK 按需构建与探针调用**：仓库不跟踪 `app-release.apk`，源码更新或缺失时自动调用 Gradle 构建并 `adb install -r -g`，随后通过 `content query` 查询 `BinderProber` 生成 `accessible_services.txt`。探针缺失时平滑降级为纯静态模式。

### 4.3 Java 静态分析与类差异引擎：`java_analyzer`
由 Gradle 打包为 fat JAR（`analyzer-1.0.0-all.jar`），通过 `analyzer.sh` 自动按需构建并执行，内部包含三大子能力：

1. **组件权限分析（`components/`）**：
   - `ManifestParser` 解析全部 APK 的 `AndroidManifest.xml`，保留所有导出/非导出、启用/禁用组件（含 `activity-alias` 目标继承、deeplink、provider 读写权限与 `path_permission`），输出 `all_comp.json`。
   - `ComponentAnalyzer` 识别 `exported=true && enabled!=false` 且权限未定义或保护级别不足（非 `signature|privileged|system|internal|preinstalled`）的组件写入 `accessible_comp.json`；检测到缺少 `exported` 字段的旧缓存时自动触发重扫。
2. **Java AIDL 搜索（`aidl/` + `jadx/`）**：
   - 扫描 `packages/android/` 及 `apex/*/javalib/`（跳过软链接防重复加载），识别 AIDL 三件套（`Default` / `Stub` / `Stub.Proxy`），沿继承链 BFS 定位实现类并保留底层原始类名（如 `$1`），默认按 `service_list.txt` 过滤（`--ignore-registered` 可全量输出），并结合 `accessible_services.txt` 标记 `[accessible=1|0|unknown]`。
3. **全量 DEX 特征库导出引擎（`dexexport/DexExportMain.java` + `DexFingerprint.java`）**：
   - 基于 `smali-dexlib2` 逐容器流式扫描 `packages/**/*.apk`、`packages/**/*.jar` 与 `apex/*/javalib/*.jar`（跳过软链接与 `auto_generated_rro_product`），原子写入单文件 SQLite 数据库 `<workspace>/dex_index.db`。
   - **逐方法抗噪指纹（`DexFingerprint`）**：
     - 过滤 `nop` 与寄存器间 `move*`，基于过滤后指令序列构建地址索引映射分支偏移与 `try/catch`；
     - 归并 DEX 编码宽度变体（`/range`、`/2addr`、`/lit8`、`/lit16`、`const-string/jumbo`、`goto/*`、`const/*`、`const-wide/*`）；
     - 归一化编译器/R8 合成符号（`$$ExternalSynthetic*`、`lambda$...$N`、`access$N`、`$r8$*`、`-$$Nest$*`）及非标准库的 R8 短混淆类名/方法名/字段名（仅豁免 `java/`、`javax/`、`kotlin/`、`dalvik/` 等标准库）；
     - 将 Android `0x01`/`0x7f` 资源 ID 常量归一化为 `#RES`。
   - **离线特征表（20B SHA-1 `BLOB`）**：包含 `meta`（`schema_version=3`）、`containers`、`symbols`（调用目标字典）、`classes`（`exact_hash`、`fuzzy_hash`、`string_hash`、`method_count`、`field_count`）、`methods`（`exact_body_hash`、`insn_count`、`simhash` 16B 128-bit 归一化指令 SimHash）、`fields`（`name`、`type_desc`、`access_flags`、`value_hash` 覆盖字面量、`<clinit>` 跨静态辅助方法与 `<init>` 跨重载去重初始化追踪）、`class_strings`（含 `idx_strings_class` 与 `idx_strings_hash` 索引）、`call_edges`（类级）、`method_call_edges`（类内/外部类/父类方法级调用边，含折叠 Lambda）及 `jsb_methods`（`@JavascriptInterface` 注解方法表），直接供 `diff_analyzer` 秒级离线查询。

### 4.4 Native 静态分析：`native_analyzer`
零第三方 Python 依赖，扫描各分区与 `apex/`（去重软链接）的 ELF 二进制：
- **Descriptor 提取**：覆盖标准 AIDL 字符串、C++ `String16` UTF-16LE 常量、非标准命名与 Rust v0 mangling；
- **多层服务端判定**：综合 C++ Itanium ABI（`{len}Bn{Name}`）、Rust mangling 与动态符号表（`AIBinder_Class_define`、`AServiceManager_addService`、`defaultServiceManager`），缓解 strip 与 `-fno-rtti` 漏报；
- **架构与方法还原**：识别 `libbinder` / `ndk` / `rust` backend；交叉引用 `service_aidl.txt` 或解析 `Bp{Name}` 导出符号并调用 `c++filt`/`llvm-cxxfilt` 还原 C++ 方法签名；定位 `Bn{Name}::onTransact` / `on_transact` 虚地址。

### 4.5 盲区对账：`post_analyzer`
读取 `accessible_services.txt`、`accessible_service_aidl.txt`、`accessible_native_aidl.txt` 执行差集对账，输出实机可达但静态未还原出 AIDL 的盲区服务（标记 `no_aidl_matched` 或 `empty_descriptor`），并在终端打印覆盖率汇总。

### 4.6 双固件差异与相似度分析：`diff_analyzer`
纯 Python 实现（`diff.py` + `dex_diff_db.py` + `resource_similarity.py` + `resource_diff_db.py` + `system_config_diff.py`），直接通过标准库 `sqlite3` 读取双侧 `dex_index.db`，每次运行同步原子产出四份互补产物：`<candidate>/dex_diff.db`（全量包→类→函数/字段/内部类相似度库，`changed_only`）、`<candidate>/resource_diff.db`（全量 APK 逐文件资源增删改与 XML 相似度库，`changed_only`）、`<candidate>/system_config.diff`（`getprop`/`settings_*`/`build_flags.json`/`aconfig_flags.pb`/各分区 `etc/` 文本与 XML 配置的标准 unified diff，不含 `selinux`/`init`）以及 `<candidate>/diff.json`（`schema_version: 5`，面向攻击面的结构化差异报告）；同时 `common/dex_db.py` 提供 `DexDiffDB`（含按需从双侧 APK/JAR 抽取变化类明文 `strings_added/removed` 与 `fields` 字面量/初始化器差集的 `inspect_class_plaintext()`）、`DexIndexDB` 与 `ResourceDiffDB` 只读查询封装：

- **差异产物契约分工**：
  - `diff.json`：**按契约仅承载攻击面差异**（覆盖所有可能跨进程/跨边界的入口与暴露面，即使并非直接开放给第三方应用——包含导出与非导出全部组件以支持高权限多跳攻击路径分析，涵盖组件入口回调、`BROWSABLE` 暴露态、`grantUriPermissions`、`@JavascriptInterface` 标签增删与代码体变更、权限定义、Java/Native Binder 服务与接口变化、APEX 增删及对应相似度摘要；下游结合 `all_comp.json`/`accessible_comp.json` 消费），**不展开**普通非组件/非 Binder 类的全量明细；
  - `dex_diff.db`：承载全量「包 → 类 → 函数 / 全局变量 / 内部类」代码级差分与相似度，供下游 Agent 深度检索普通业务/白名单/新特性类，并可经 `DexDiffDB.inspect_class_plaintext()` 按需从双侧 APK/JAR 抽取明文差集；
  - `resource_diff.db`：承载全量 APK 逐文件资源增删改/重命名与 XML 语义相似度；
  - `system_config.diff`：承载系统属性、Settings、Build/Aconfig Flags 及各分区 `etc/` 文本/XML 配置的标准 unified diff。
- **Fail-Closed 与 `dex_index.db` 强校验**：双侧 `dex_index.db` 为强依赖，缺失或为空时报错退出（exit 2）且**不可被 `--ignore-missing` 跳过**；对旧库缺失 `idx_strings_class` 的情况通过 `PRAGMA index_list` 自动检测并走单次扫描预取（`prefetch_strings()`）。其他产物缺失默认报错，仅显式 `--ignore-missing` 时标记 `unavailable`。
- **APK SHA256 运行期剪枝与跨包隔离**：多线程计算 APK SHA256 仅用于跳过未变包的字节码检测，不写入最终报告；组件类比对与回填严格按 `(package, className)` 隔离并统一支持 `activity-alias → targetActivity`，避免跨包同名三方/AndroidX 组件类串扰。
- **类级/包级 DEX 相似度与两层 APK 资源相似度**：
  - **方法级与类级相似度**：方法级基于 `methods.simhash`（128-bit 归一化指令 unigram + bigram SimHash，且已将 `lambda$`/`access$`/`-$$Nest$`/`$$ExternalSynthetic*` 递归折叠进调用宿主方法）按 $\max(0, \cos(\pi \cdot d / 128))$ 估算连续相似度，输出于组件 `entrypoint_changed[].methods_changed` 与 `binder.changed[].methods_changed` 对象数组并直接参与类级加权；类级按顶层外部类聚合（全部内部类与匿名内部类归入 `inline_classes` 表并消除匿名类 `$1 → $2` 编号平移），采用**按实际代码量比例分配**的动态加权（85% 核心代码体按方法指令总量 $W_m$、字段权重 $W_f$ 与内部类代码量 $W_i$ 占比动态分配 + 7.5% 字符串 Jaccard + 7.5% 调用边 Jaccard，缺项重归一），输出于 `dex_diff.db` 及 `diff.json`（可选附带 `fields_*` 与 `inline_classes_*`）；
  - **统一 SimHash 近似配对（R8 强混淆类 + 类内方法改名/签名变化）**：类级与方法级共用同一套 128-bit SimHash + 确定性贪心 1-to-1 最大权配对引擎（`_simhash_fuzzy_pair`，大规模集合自动启用 16-band × 8-bit LSH 索引）。对 R8 强混淆包中 `exact_hash` 不同的同名混淆类先释放防错配，经 `fuzzy_hash` 精确重命名抵消后，将剩余混淆类的方法 SimHash 按指令数加权聚合为类级 SimHash 执行“改名 + 改代码”配对（写入 `classes.old_desc` 并产出完整方法明细）；对类内未精确匹配的方法同步执行近似配对，消除参数变化/方法重命名导致的 `removed + added` 拆分；
  - **整包 DEX 相似度（`packages.changed[].similarity`）**：按类 `method_count` 加权，计入 `exact_hash` 精确匹配、`fuzzy_hash` R8 重命名抵消及 `changed` 类（含 R8 近似配对类）的类级相似度贡献；
  - **整包两层资源相似度（`packages.changed[].resources_similarity`，`resource_similarity.py`）**：第一层扫描 ZIP Central Directory（零解压）做 CRC 精确匹配与 `(ext, size, crc)` 1-to-1 资源路径混淆抵消；第二层仅对 CRC 变化项按需解压，纯 Python 解析 `resources.arsc`（含 split APK 合并、`FLAG_SPARSE`/`FLAG_OFFSET16`/`FLAG_COMPACT` 与 `typeIdOffset`）、AXML（归一化 `0x01`/`0x7f` 资源 ID）及文本 `assets/**`，综合 `0.40 × arsc + 0.60 × files`；
  - **舍入规则**：保留 3 位小数，真实值 `< 1.0` 时绝不向上四舍五入至 `1.0`（上限 `0.999`）。
- **精简、面向下游扫描器的五段式 Schema**：
  1. `files`：基线与候选路径；
  2. `packages`：`added`/`removed` 仅列包名；`uid_changed` 仅记录跨 `10000` 边界或 `< 10000` 内部变化（`value`/`old`）；`changed` 按包聚合，包含整包 `similarity` 与 `resources_similarity`，包级变更（`uses_permissions_*`、`protected_broadcasts_*`、`unresolved_classes`）与 `components` 平级；`components` 内将**入口回调变化（`entrypoint_changed`）**与**其余变化（`changed`，排除不涉及可达性变化的纯清单改动）**互斥拆分为对象数组 `[{"name", "similarity"?}]`；
  3. `permissions`：基于 `permissions/permissions.txt`，`definitions.added/removed` 仅列权限名，`changed` 以 `value`/`old` 记录变化字段；
  4. `binder`：`added`/`removed`、`newly_accessible`/`newly_blocked`（最终可达/不可达集合）置于 `changed` 之前；`changed` 统一收敛接口增删改及纯 `body_changed` Java 服务，支持薄壳内部类 `enclosing` 回退、自定义父类 2 跳 `super` 回退以及基于 `method_call_edges` 的类内/外部类/父类方法级调用图反向传播，通过 `impl.status` + `impl.similarity`（类级）+ `methods_changed`（精确到 `service_aidl.txt` 原始签名的接口方法级变化）形成分层信号；Native 接口同步记录 `so`/`backend` 变化与同路径二进制 `so_changed` SHA-256 变更；
  5. `apex`：仅输出新增/删除模块（含无依赖 protobuf varint 解析的 `version`、去重嵌套目录后的确定性 `digest` 与文件列表）。

### 4.7 设备端探针与动态验证：`AttackSurfaceExplorer`
- **BinderProber & DataProvider**：以普通 `untrusted_app` 身份反射调用 `ServiceManager.getService(name)` 仅检查 `IBinder` 存活性（不触发业务事务，避免系统服务异常），通过 `content://net.wrlu.ase.probe/binder_service` 导出。`DataProvider` 校验 `Binder.getCallingUid()`，仅允许本应用、`system(1000)`、`shell(2000)`、`root(0)` 访问。
- **动态脚本框架（`runner.py` + `ScriptExecutionService`）**：
  - 主机端自动调用 `javac` + `d8` 将实现 `AseScript` 的 `.java` 编译为 DEX 并推送设备；
  - 设备端 `ScriptExecutionService` 声明 `android.permission.DUMP`（仅 shell/root 可启动，阻断三方应用触发），运行在独立 `:runner` 前台服务进程实现崩溃隔离，且 `HiddenApiBypass` 仅在该进程启用；
  - 动态 DEX 加载前设 `setReadOnly()`，结合 `run_id` 防陈旧结果，输出路径限定在应用目录与 `/data/local/tmp/`，执行结果经 `DataProvider` 以 JSON 回传。

### 4.8 交互式检索：`ase_shell`
- 类 gdb 风格的命令行 REPL（支持 `-c` 非交互执行、命令注册装饰器 `@command`、Tab 补全与 readline 历史、Ctrl+C 安全退出）。
- **词法路径沙箱**：`ctx.resolve()` 仅允许访问 ASE 产物目录与结果文件，不跟随符号链接，自动忽略 `.DS_Store` 及非产物笔记。
- 内置仿 adb 语义命令：`pm list` / `pm list packages [filter]` / `pm list <pkg>` / `pm uninstall <pkg>`（同步清理本地包目录及 `package_index.csv`、`all_comp.json`、`accessible_comp.json` 记录）、`service list [service]`。

---

## 5. 关键横切设计

| 维度 | 设计策略 |
|---|---|
| **按需构建（Zero Binary Tracking）** | 仓库不提交 `app-release.apk` 与 `analyzer-1.0.0-all.jar`；`collector`、`runner.py`、`analyzer.sh` 均在产物缺失或源码更新时自动触发 Gradle 构建 |
| **安全与权限边界** | 设备端不要求 root；`DataProvider` 校验调用方 UID；`ScriptExecutionService` 受 `DUMP` 权限保护、`:runner` 进程隔离、动态 DEX 只读、`result_file` 路径白名单；`ase_shell` 词法路径隔离 |
| **降噪与量化信号** | `diff_analyzer` 结合指令编码归一化、合成符号归一化、资源 ID 归一化、R8 短混淆符号归一化消除伪变化；按 `(package, className)` 隔离跨包组件类；提供类/包 DEX 相似度与两层资源相似度，并用 `body_changed` + `methods_changed`/`entrypoint_changed` 精准分层 |
| **容错与降级** | 非 root `adb pull` 失败容错与详细报错；探针不可用时降级为纯静态分析；`c++filt` 缺失时告警跳过签名还原；`diff_analyzer` 对 `dex_index.db` 强制校验，其他产物默认 Fail-Closed 并支持 `--ignore-missing` 显式降级 |

---

## 6. 技术栈与外部依赖

- **Python 3.9+**：`collector`、`native_analyzer`、`post_analyzer`、`diff_analyzer`、`ase_shell`、`runner.py`（均无第三方 Python 包依赖，仅使用标准库）
- **Java 21+ / Gradle 8.5+**：`java_analyzer`（JADX + `smali-dexlib2` + Gson）、`AttackSurfaceExplorer`（Android SDK 37 + `HiddenApiBypass`）
- **系统工具**：`adb`（设备交互）、`c++filt` / `llvm-cxxfilt`（可选，Native C++ 方法签名 demangle）
