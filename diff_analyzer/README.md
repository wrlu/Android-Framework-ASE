# diff_analyzer

比较两个已完成分析的 ASE dump，默认同步输出四份分工明确的产物：

```text
<candidate>/diff.json           # 攻击面结构化差异报告（按契约覆盖所有可能跨进程/跨边界的入口与暴露面）
<candidate>/dex_diff.db         # 全量「包 → 类 → 函数 / 字段 / 内部类」代码级差异 SQLite 数据库
<candidate>/resource_diff.db    # 全量 APK 逐文件资源增删改与 XML 相似度 SQLite 数据库
<candidate>/system_config.diff  # 系统属性 / Settings / Flags / etc 文本与 XML 配置标准 unified diff
```

> [!NOTE]
> **产物职责契约**：`diff.json` 按约定只表达**攻击面层面**的差异——即所有可能跨进程/跨边界的入口与暴露面（即使并非直接开放给第三方应用，因此同时涵盖导出与非导出全部组件以支持高权限多跳攻击路径分析），包括组件入口回调、Deeplink `BROWSABLE`、`grantUriPermissions`、`@JavascriptInterface` 标签增删与实现变化、权限定义、Java/Native Binder 接口、APEX 模块增删及对应相似度摘要（下游结合 `all_comp.json` / `accessible_comp.json` 消费），不展开非组件/非 Binder 普通类的全量明细；新特性、白名单类、逐文件资源与系统配置等深度检索请直接消费 `dex_diff.db`、`resource_diff.db` 与 `system_config.diff`。

---

## 使用

```bash
# 全量差异（packages + permissions + binder + apex + 类方法体）
python3 diff_analyzer/diff.py <baseline_dump> <candidate_dump>

# 指定输出路径
python3 diff_analyzer/diff.py <baseline_dump> <candidate_dump> -o report.json

# 某侧产物缺失时仍继续（对应区段标记 unavailable，退出码 0）
python3 diff_analyzer/diff.py <baseline_dump> <candidate_dump> --ignore-missing
```

| 参数 | 说明 |
|------|------|
| `baseline` | 基线（旧）dump 目录 |
| `candidate` | 候选（新）dump 目录 |
| `-o, --output` | 输出路径（默认 `<candidate>/diff.json`） |
| `--workers` | APK 哈希与资源相似度并发线程数（默认 8） |
| `--quiet` | 不打印终端摘要 |
| `--ignore-missing` | 产物缺失时继续，受影响区段标记 `unavailable` |

---

## 输入与前置条件

两个目录都应是已完成 `collector`、`java_analyzer`（含 `--dex-export` 生成 `dex_index.db`）、`native_analyzer`、`post_analyzer` 的 ASE dump。

类级与方法体差异直接通过 Python 标准库 `sqlite3` 读取双侧 `<dump>/dex_index.db`（无需在 diff 时启动 JVM 或重新解析 APK/JAR）。

### 缺失产物策略

- **`dex_index.db` 为强依赖**：任一侧缺失或为空时直接报错退出（exit 2）并提示先执行 `./run.sh <dump> --dex-export`，**不能通过 `--ignore-missing` 跳过**（避免将缺失索引误判为方法体未变）。
- **离线 dump 隔离（`metadata.json`）**：若任一侧 `<dump>/metadata.json` 标记 `source == "offline_rom"`，`diff.py` 自动放宽仅运行态产物（`service_list.txt`、`accessible_services.txt`、`permissions/permissions.txt`）的缺失检查（仍对 `dex_index.db`、`all_comp.json` 等静态产物保持强校验），并在 `diff.json` 的 `files` 中透传 `baseline_source` / `candidate_source`。
- 其他产物缺失时默认同样报错退出（exit 2），避免把“没跑分析”误判为“组件/接口全删”：

- 空文件按缺失处理；
- APEX 还会用 `apex_index.csv` 校验模块是否真正落盘；
- 不对 `system/framework/*.jar` 或 APEX 内 `javalib` 做 sha256。

只有显式 `--ignore-missing` 才会继续；对应区段标记为不可用（`packages` / `binder` / `apex` 的 `availability.available=false`，`permissions.available=false`），缺失项记录在 `reasons` / 顶层 `missing_artifacts`。

---

## 输出结构

当前 `schema_version` 为 `5`：

```text
schema_version
generated_at
files
packages
permissions
binder
apex
```

```json
"files": {
  "baseline": "/path/to/baseline_dump",
  "candidate": "/path/to/candidate_dump"
}
```

---

### packages

```json
"packages": {
  "availability": {"available": true, "reasons": []},
  "added": ["com.example.new"],
  "removed": ["com.example.old"],
  "uid_changed": [
    {"package": "com.example", "value": "1000", "old": "10123"}
  ],
  "changed": [
    {
      "package": "com.example",
      "similarity": 0.985,
      "resources_similarity": 0.962,
      "uses_permissions_added": ["android.permission.CAMERA"],
      "uses_permissions_removed": [],
      "protected_broadcasts_added": [],
      "protected_broadcasts_removed": [],
      "unresolved_classes": [],
      "components": {
        "added": ["com.example/com.example.New"],
        "removed": [],
        "entrypoint_changed": [
          {
            "name": "com.example/com.example.MainActivity",
            "similarity": 0.873,
            "methods_changed": [
              {"name": "onCreate(android.os.Bundle):void", "similarity": 0.912}
            ]
          }
        ],
        "changed": [
          {"name": "com.example/com.example.Svc", "similarity": 0.961}
        ],
        "newly_exported": ["com.example/com.example.New"],
        "newly_hidden": [],
        "permission_changed": [],
        "provider_permission_changed": [],
        "newly_accessible": [],
        "no_longer_accessible": [],
        "intent_filter_changed": [],
        "path_permission_changed": []
      }
    }
  ]
}
```

- `added` / `removed`：只列包名。
- `uid_changed`：只记录跨 `10000`（系统/应用 UID 分界）或双方都 `< 10000` 的变化；双方都 `>= 10000` 的应用 UID 重分配忽略。字段为 `value`（当前 UID）和 `old`（旧 UID）。
- `packages.changed[].similarity`：整包 DEX 相似度（按类方法数加权，计入 `exact_hash` 精确匹配与 `fuzzy_hash` 1-to-1 R8 重命名抵消；保留 3 位小数，真实值 `< 1.0` 时不向上四舍五入至 `1.0`，最高为 `0.999`；包无 DEX 类时省略）。
- `packages.changed[].resources_similarity`：整包资源相似度（两层分析，排除 `AndroidManifest.xml`/`classes*.dex`/`META-INF/*`/`lib/*`；第一层 ZIP Central Directory 精确 CRC 匹配 + `(扩展名, size, crc)` 1-to-1 资源路径混淆抵消；第二层仅对 CRC 变化项按需解压，解析 `resources.arsc` 二进制表、`res/**/*.xml`（AXML，归一化 `0x01`/`0x7f` 资源 ID）与 `assets/**` 文本文件；综合 `0.40 × arsc + 0.60 × files`，缺项按非空维度重归一，真实值 `< 1.0` 上限 `0.999`；无资源条目时省略）。
- 包内 `components`：`entrypoint_changed` 为对象数组 `{"name": "...", "similarity": 0.873, "methods_changed": [{"name": "onCreate(...):void", "similarity": 0.912}]}`（`methods_changed` 列出变化的框架入口回调及其方法级相似度；新增重写、经 `enclosing` 间接传播或旧版 v1 库省略方法 `similarity`），`changed` 为对象数组 `{"name": "...", "similarity": 0.961}`（仅清单变化的 `changed` 条目省略 `similarity`）；两者在类存在全局变量或内部类变化时额外附带可选的 `fields_added`/`fields_removed`/`fields_changed` 与 `inline_classes_added`/`inline_classes_removed`/`inline_classes_changed`（为空时省略）；其余分类为组件名数组。
- 包级 `uses_permissions_*` / `protected_broadcasts_*` / `unresolved_classes` / `jsb_added` / `jsb_removed` / `jsb_changed` 与 `components` 平级（为空时省略）；其中 `jsb_added` / `jsb_removed` 仅统计 `@android.webkit.JavascriptInterface` 标签的新增与移除（格式 `ClassName.method(args):ret`），`jsb_changed` 为对象数组 `[{"name": "ClassName.method(args):ret", "similarity": 0.912}]`，统计双侧均带 `@JavascriptInterface` 且方法体发生变化的 JSB 方法及其方法级 SimHash 相似度。
- `added` / `removed` 包不展开组件明细；下游需按包名回查候选/基线的 `all_comp.json`。

#### components 分类

| 字段 | 含义 |
|------|------|
| `added` / `removed` | 组件新增/删除 |
| `entrypoint_changed` | 组件框架入口回调（如 `onCreate`/`onNewIntent`/`onStartCommand`/`onBind`/`onReceive`/`query`/`call` 等）直接变化，或经 `method_call_edges` 类内/外部类/自定义基类（2 跳，排除 SDK、`androidx`、`com.google.android.material`）方法级调用链（含折叠 Lambda）传递到变化的辅助方法 |
| `changed` | 其余非入口方法体变化，或涉及 `newly_accessible` / `no_longer_accessible` 的清单变化（不含已在 `entrypoint_changed` 中的组件；不涉及可达性变化的纯清单属性改动不计入 `changed`） |
| `newly_exported` / `newly_hidden` | `exported` 变为 true/false |
| `newly_browsable` / `no_longer_browsable` | 可用且导出的 `android.intent.category.BROWSABLE` 组件新增/失去可从浏览器拉起的暴露态 |
| `permission_changed` | 组件 `android:permission` 变化 |
| `provider_permission_changed` | provider 读/写权限变化 |
| `grant_uri_permissions_changed` | provider `android:grantUriPermissions` 变化 |
| `newly_accessible` / `no_longer_accessible` | 最终可达性状态变化 |
| `intent_filter_changed` | intent-filter/action/category/data 变化 |
| `path_permission_changed` | provider `path_permission` 变化 |

`enabled="false"` 组件仍保留在 `all_comp.json`，但不计入 `accessible_comp.json`，diff 也不会把它视为 accessible。

---

### permissions

```json
"permissions": {
  "available": true,
  "reasons": [],
  "definitions": {
    "added": ["android.permission.NEW_PERMISSION"],
    "removed": ["com.example.OLD_PERMISSION"],
    "changed": [
      {
        "name": "android.permission.EXECUTE_APP_FUNCTIONS",
        "protectionLevel": {
          "value": "normal",
          "old": "internal|privileged|knownSigner"
        }
      }
    ]
  }
}
```

- `definitions.added` / `removed`：只列权限名。
- `definitions.changed`：只列出实际变化字段，使用 `value`（当前）和 `old`（旧值）。
- 不再输出 `summary` / `files`。

---

### binder

```json
"binder": {
  "availability": {
    "registry": true,
    "accessibility": true,
    "aidl": true,
    "reasons": []
  },
  "added": ["app_interaction"],
  "removed": ["selection_toolbar"],
  "newly_accessible": ["app_interaction"],
  "newly_blocked": [],
  "unresolved_classes": [],
  "changed": [
    {
      "name": "activity_task",
      "type": "java",
      "descriptor": "android.app.IActivityTaskManager",
      "impl": {
        "name": "com.android.server.wm.ActivityTaskManagerService",
        "status": "body_changed",
        "similarity": 0.942
      },
      "methods_added": ["..."],
      "methods_removed": ["..."],
      "methods_changed": [
        {"name": "android.app.IActivityTaskManager.moveTaskToFront(...):void", "similarity": 0.992}
      ]
    }
  ]
}
```

- `added` / `removed`：只列服务注册名，不展开接口/方法。
- `newly_accessible` / `newly_blocked`：最终可达性状态集合，包含新增可达、变更可达、移除不可达、变更不可达；不等同于单纯的 `False→True` / `True→False`。
- `changed`：接口级明细，不再带冗余的 `status` 字段。
- 已有服务上的接口新增/删除也进入 `changed`，通过 `methods_added` / `methods_removed` 表达；AIDL 签名未变但 `impl` 类方法体发生变化的 Java 接口（纯 `body_changed`）同样进入 `changed`，且不输出 `methods_added` / `methods_removed`。
- `methods_changed`：Java 接口双侧共有的 AIDL 方法中，自身方法体变化或经 `{impl, enclosing, super}` 调用链可达变更方法的精确子集，为对象数组 `[{"name": "...", "similarity": 0.992}]`（`name` 格式与 `methods_added`/`methods_removed` 一致；直接变化的方法在 `dex_index.db` 含 `methods.simhash` 时附带方法级 `similarity`，经 `enclosing` 间接传播或旧版 v1 库时省略 `similarity`；为空时省略整个字段）；与类级 `impl.status = "body_changed"` 构成两层信号。
- `type`：`java` / `native`；native 条目没有 `impl`。
- `impl.status`：`body_changed` / `unchanged` / `added` / `removed` / `unresolved`；impl 类被替换时额外输出 `old`；若薄壳内部类（如 `$BinderService` / `$Stub`）本身未变但其外部类变化，输出 `enclosing`；若继承型服务本身未变但自定义父类（最多回溯 2 级，跳过 `Object`/`Binder`/`$Stub`）变化，输出 `super`；`status == "body_changed"` 时额外输出 `similarity`（按实际代码量动态加权：85% 核心代码体由方法指令数、字段权重与内部类代码量按占比分配，叠加 7.5% 字符串 Jaccard + 7.5% 调用边 Jaccard，缺项按剩余维度重归一，保留 3 位小数，真实值 `< 1.0` 时不四舍五入至 `1.0`，上限 `0.999`），并在存在全局变量或内部类变化时额外附带可选的 `fields_added`/`fields_removed`/`fields_changed` 与 `inline_classes_added`/`inline_classes_removed`/`inline_classes_changed`（为空时省略）。
- Native 接口的 `.so` / `backend` 与 `.so` 二进制哈希变化：

```json
"so": {"value": ["system/lib64/libfoo.so"], "old": ["vendor/lib64/libfoo.so"]},
"backend": {"value": ["ndk"], "old": ["libbinder"]},
"so_changed": ["system/lib64/libfoo.so"]
```

  `so_changed` 列出双侧路径相同但二进制 SHA256 发生变化的 `.so`（即使 AIDL 签名与路径未变，纯 `.so` 内容变化的 Native 接口也会进入 `binder.changed`）。

- `onTransact` 地址不参与比较；方法名中的地址前缀会被归一化。
- `binder.summary` 已移除。

---

### apex

```json
"apex": {
  "availability": {"available": true, "reasons": []},
  "apex": {
    "added": [
      {
        "name": "com.example.module",
        "version": 1,
        "digest": "...",
        "files": {"added": ["..."], "removed": []}
      }
    ],
    "removed": []
  }
}
```

- 只展开 APEX 模块新增/删除；共同模块的 version/digest 变化不展开、不计数。
- 不再输出 `signature` / `summary`。

---

## 类级方法体差异

类差异不单独输出 `bytecode`，而是并入 `packages` 与 `binder`：

- 组件类按 `(package, className)` 严格隔离解析（`activity-alias` 统一按 `targetActivity` 解析与回填），避免跨包同名三方/AndroidX 组件类串扰；若内部类组件本身未变，但方法体中实际引用了其外部类（调用外部类方法或访问外部类字段）且该外部类发生变化，也会记入变更；
- 组件新增/删除时，类状态固定为 `added` / `removed`（即使该类在另一侧已存在）；只有两侧都存在的组件才比较方法体；
- Binder impl 类来自 `service_aidl.txt`，所有 impl 都执行真实类检测；有 `methods_added/removed` 也不跳过；
- 内部类 `$` / `.` 自动归一化；只输出变化和无解析结果，未变化的类不展开。

指纹只包含：

- 方法签名；
- 归一化指令（归并 `/range`、`/2addr`、`/lit8`、`/lit16`、`const-string/jumbo`、`goto/*`、`const/*`、`const-wide/*` 等编码宽度变体，跳过 `nop` 与寄存器间 `move*`）、规范化引用（归一化 `$$ExternalSynthetic*`、`lambda$...$N`、`access$N`、`$r8$*`、`-$$Nest$*` 合成符号，以及非标准库类的 R8 短混淆类名/方法名/字段名，覆盖组件与 Binder 两侧）、字面量（Android `0x01`/`0x7f` 资源 ID 归一化为 `#RES`）、分支/switch keys、try/catch；
- 排除 debug 信息、地址、寄存器、synthetic 方法（`lambda$`、`$$ExternalSynthetic`、`access$`、`$r8$`、`-$$Nest$`）；
- 字段、注解、类继承关系等结构变化不计入。

APK sha256 只在运行期用于判断包是否变化、跳过未变包的类检测，不写入最终 `diff.json`。

---

## 相似度计算

所有相似度结果保留 3 位小数，且**真实值 `< 1.0` 时绝不向上四舍五入至 `1.0`（上限 `0.999`）**；真实值等于 `1.0` 时输出 `1.0`。

- **方法级 DEX 相似度**：基于 `dex_index.db` 中 `methods.simhash`（128-bit 归一化指令 unigram + bigram SimHash，不含绝对跳转行号），按 $\max(0, \cos(\pi \cdot d / 128))$ 估算连续相似度（`exact_body_hash` 相等直接为 `1.0`，不等时上限 `0.999`；旧版 v1 库无 `simhash` 时自动退化为 `0/1` 精确匹配）。对于类内未精确匹配的方法（如参数增删 `foo(I)V → foo(IZ)V` 或 R8 方法重命名 `a() → b()`），通过统一 128-bit SimHash 近似配对引擎（`_simhash_fuzzy_pair`，支持 exact_hash 预配对、代码量比值护栏、`<init>`/`<clinit>` 隔离与确定性贪心 1-to-1 最大权匹配）自动归类为 `changed` 而非 `removed + added`。输出于 `packages.changed[].components.entrypoint_changed[].methods_changed[].similarity` 与 `binder.changed[].methods_changed[].similarity`，并直接参与类级相似度加权。
- **类级 DEX 相似度**：采用**按实际代码量比例分配**的动态加权（Lambda/合成方法变更自动折叠计入宿主方法，内部类与匿名内部类统一归入顶层外部类管理并消除匿名类 `$1 → $2` 编号平移影响）：
  - **核心代码体（85%）**：按实际代码体量动态合并方法、全局变量与内部类三项，即 $\frac{W_m \cdot S_m + W_f \cdot S_f + W_i \cdot S_i}{W_m + W_f + W_i}$，其中 $W_m = \sum \max(\text{insn}_a, \text{insn}_b)$ 为外部类方法指令总量，$W_f = 2 \times |\text{fields}|$ 为字段权重，$W_i = \sum \text{vol}(\text{inner})$ 为全部内部类实际/估算代码总量；纯常量白名单类自动以字段为主导，重逻辑大类自动以方法为主导，薄壳外部类 + 重内部类自动以内部类为主导；
  - **辅助语义信号（15%）**：`0.075 × 类字符串 Jaccard + 0.075 × 调用边 Jaccard`（缺项按非空维度重归一）；
  - **R8 强混淆类防错配与近似配对**：当双侧同名混淆类（含 `La0a;` 等根包短名）的 `exact_hash` 不同时，不盲目按同名强配，而是释放进入统一两阶段配对池：Stage 1 按 `fuzzy_hash` 精确抵消未改代码的 R8 移位类（`renamed`），Stage 2 将剩余混淆类的逐方法 128-bit SimHash 按指令数加权聚合为类级 128-bit SimHash，复用与方法级相同的 `_simhash_fuzzy_pair` 引擎（大规模包自动启用 16-band × 8-bit LSH 加速，叠加 SDK 父类一致性护栏与字符串 Jaccard 细化）配对“改名 + 改代码”的类，记为 `status = 'changed'` 并在 `classes.old_desc` 保留旧类名；
  - 输出于 `packages.changed[].components.entrypoint_changed[].similarity`、`changed[].similarity`、`binder.changed[].impl.similarity` 及 `dex_diff.db` 的 `classes` 表。
- **包级 DEX 相似度（`packages.changed[].similarity`）**：按类 `method_count` 加权，计入 `exact_hash` 精确匹配、`fuzzy_hash` R8 重命名抵消及 `changed` 类（含 R8 近似配对类）的类级相似度贡献；单侧有 DEX 计 `0.0`，APK 未变但因清单/可达性变更进入 `packages.changed` 且含 DEX 类的包计 `1.0`，纯资源包省略。
- **包级资源相似度（`packages.changed[].resources_similarity`，`resource_similarity.py`）**：
  - 第一层（零解压）：读取包内全部 APK 的 ZIP Central Directory（排除 `AndroidManifest.xml`、根目录 `classes*.dex`、`META-INF/*`、`lib/*`、`stamp-cert-sha256`），按 `(path, crc, size)` 精确匹配，并对单侧剩余条目按 `(扩展名, size, crc)` 做 1-to-1 混淆抵消；
  - 第二层（按需解压）：仅对 CRC 变化项解压，纯 Python 解析全部 split APK 合并后的 `resources.arsc`（支持 `FLAG_SPARSE`/`FLAG_OFFSET16`/`FLAG_COMPACT` 与 `typeIdOffset`）、`res/**/*.xml`（AXML，归一化 `0x01`/`0x7f` 资源 ID）与 `assets/**` 文本文件（≤ 2 MiB）；
  - 综合 `0.40 × arsc + 0.60 × files`（缺项按非空维度重归一；无资源条目时省略）。

---

## 全量相似度数据库（`dex_diff.db`）

每次运行 `diff.py` 都会先全量计算并原子写入 `<candidate>/dex_diff.db`（固定路径，无关闭开关），再从其中提取包/类/函数级相似度写入 `diff.json`，保证两份产物数据完全一致。

> [!IMPORTANT]
> **变更剪枝约定（`storage_mode = changed_only`）**：
> - `packages` 表包含**全量所有包与 APEX/framework 模块**；
> - `classes` 表仅存储 `changed` / `renamed` / `added` / `removed` 的类；
> - `methods` 表仅存储 `status = 'changed'` 类中 `changed` / `added` / `removed` 的函数。
> - **凡是未出现在 `classes` 表或 `methods` 表中的类或函数，即表示未发生变化，相似度默认为 `1.0`。**

### 表结构（包 → 类 → 函数）

| 表 | 核心字段 | 说明 |
|---|---|---|
| `meta` | `key`, `value` | `schema_version=2`、`storage_mode=changed_only`、`baseline_dir`、`candidate_dir` 及汇总计数 |
| `packages` | `id`, `name`, `kind`, `status`, `dex_similarity`, `resources_similarity`, `classes_*`, `methods_*` | 全量包/APEX 模块级相似度与类/方法变更统计 |
| `classes` | `id`, `package_id`, `desc`, `old_desc`, `container_a/b`, `status`, `similarity`, `method_sim`, `field_sim`, `inline_class_sim`, `string_sim`, `edge_sim`, `is_obfuscated`, `is_component`, `is_binder_impl`, `methods_*`, `fields_*`, `inline_classes_*` | 顶层外部类（不再单独列内部类）；含五维拆解、方法/字段/内部类变更计数与组件/Binder 攻击面标记 |
| `methods` | `id`, `class_id`, `name`, `proto`, `status`, `similarity`, `insn_count_a/b`, `is_entrypoint` | 变化类中的变化/增删函数（Lambda/合成方法变更已折叠计入宿主方法）；含 SimHash 相似度与入口/AIDL 标记 |
| `fields` | `id`, `class_id`, `name`, `type_desc`, `access_flags`, `status`, `is_static` | 变化类中的 `changed` / `added` / `removed` 全局变量（具体字段名，未出现即未变） |
| `inline_classes` | `id`, `class_id`, `name`, `old_name`, `desc`, `status`, `similarity`, `is_anonymous` | 归属外部类的 `changed` / `added` / `removed` 内部类与匿名内部类（已消除 `$1 → $2` 编号平移，未出现即未变） |

内置索引：`packages(status)`、`packages(dex_similarity)`、`classes(package_id, similarity)`、`classes(desc)`、`classes(status)`、`methods(class_id, similarity)`、`methods(name)`、`fields(class_id)`、`fields(name)`、`fields(status)`、`inline_classes(class_id)`、`inline_classes(desc)`、`inline_classes(status)`。

### Python 查询工具类（免手写 SQL）

仓库提供零依赖只读封装 [common/dex_db.py](../common/dex_db.py)（`DexDiffDB`、`DexIndexDB` 与 `ResourceDiffDB`），支持直接传 dump 目录或 `.db` 文件路径、自动兼容 Java 类名与 DEX 描述符：

```python
from common.dex_db import DexDiffDB, ResourceDiffDB, fetch_page

with DexDiffDB("<candidate_dump>") as db:
    pkgs = db.list_packages(status="changed", limit=10)
    cls = db.get_class_with_methods("com.android.server.healthconnect.HealthConnectServiceImpl")
    sim = db.get_class_similarity("com.example.UnchangedClass")  # 未出现返回 1.0
    hot = db.list_methods(only_entrypoints=True, status="changed", max_similarity=0.8, limit=20)

    # 分页查询：使用 fetch_page()（1-based 页码，基于 limit+1 返回 has_more，无额外 COUNT(*)）
    res = fetch_page(db.list_classes, page=1, page_size=50, package="android", status="changed")
    # res = {"items": [...], "page": 1, "page_size": 50, "offset": 0, "has_more": True, "next_offset": 50}

    # 按需直接从双侧 APK/JAR 抽取变化类的明文字符串增删与字段字面量/初始化器差集
    pt = db.inspect_class_plaintext("com.android.server.notification.NotificationListenerStats")

with ResourceDiffDB("<candidate_dump>") as rdb:
    xmls = fetch_page(rdb.list_files, page=1, page_size=20, package="com.android.settings", kind="xml", status="changed")
```

所有可能返回大量结果的列表/检索方法（`DexDiffDB` 的 `list_packages`/`list_classes`/`list_methods`/`list_fields`/`list_inline_classes`、`ResourceDiffDB` 的 `list_packages`/`list_files` 以及 `DexIndexDB` 的全部列表/反查方法）均支持配合 `fetch_page()` 分页查询（底层具备确定性 `ORDER BY` 排序）。

---

## 资源逐文件差异库（`resource_diff.db`）

每次运行 `diff.py` 同步原子生成 `<candidate>/resource_diff.db`（`schema_version = 1`，`storage_mode = changed_only`）：
- `packages`：全量 APK 包级 `resources_similarity`、`arsc_similarity`、`files_similarity` 与增删改/重命名文件计数；
- `resource_files`：精确到具体资源文件的 `added` / `removed` / `changed` / `renamed` 明细（`kind` 区分 `xml` / `asset_text` / `asset_bin` / `res_bin` / `other`，`xml` 与文本 `assets` 记录 AXML/文本语义相似度 `similarity`；未出现即未变 `1.0`）。

---

## 系统文本与配置统一差分（`system_config.diff`）

每次运行 `diff.py` 同步原子生成 `<candidate>/system_config.diff`（标准 unified diff 格式，含 `diff --git` 头与 3 行上下文，可直接用 `diffstat` / IDE / Agent 原生阅读；也可独立运行 `python3 diff_analyzer/system_config_diff.py <baseline> <candidate>`），汇总所有已采集的文本/配置类差异（排除 `selinux/` 与 `init/`）：
- `getprop.txt`、`settings_global.txt` / `settings_secure.txt` / `settings_system.txt`；
- `build_flags.txt`（从各分区 `etc/build_flags.json` 归一化为排序 `KEY=VAL`）与 `aconfig_flags.txt`（纯 Python 解析各分区 `etc/aconfig_flags.pb` 展开为 `package.name=ENABLED|DISABLED`）；
- 各分区 `etc/` 下文本/XML/JSON/conf 配置（覆盖 `permissions`、`sysconfig`、`default-permissions`、`compatconfig`、`aconfig` 等）。

---

## 下游使用约定

- `packages.added/removed`：按包名回查候选/基线 `all_comp.json`、`package_index.csv`。
- `packages.changed[].components`：组件名为 `package/Class`；类型与完整属性可在 `all_comp.json` 按名字查。
- `binder.added/removed`：按服务注册名回查 `service_list.txt`、`service_aidl.txt`、`native_aidl.txt`。
- `binder.changed`：直接包含接口/方法/impl 明细。
- 不要只查 `accessible_comp.json`：它只包含弱权限可达组件，会漏掉非导出/受保护组件。

---

## 相关文档

- [ASE 主 README](../README.md)
- [java_analyzer](../java_analyzer/README.md)
- [collector](../collector/README.md)
- [native_analyzer](../native_analyzer/README.md)
- [post_analyzer](../post_analyzer/README.md)
