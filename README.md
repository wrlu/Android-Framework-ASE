# Android Framework Attack Surface Explorer (ASE)

Android 固件攻击面分析工具，覆盖「固件采集 → 静态分析 → 盲区对齐 → 双固件差异分析」完整链路。

---

## 架构

```text
                    ┌─────────────────────────────┐
                    │ collector                   │
                    │  adb dump + BinderProber    │
                    └──────────────┬──────────────┘
                                   │ firmware dump
                 ┌─────────────────┴─────────────────┐
                 │                                   │
        ┌────────▼────────┐                 ┌────────▼────────┐
        │ java_analyzer   │                 │ native_analyzer │
        │ components/AIDL │                 │ Native AIDL     │
        └────────┬────────┘                 └────────┬────────┘
                 └─────────────────┬─────────────────┘
                                   │
                          ┌────────▼────────┐
                          │ post_analyzer   │
                          │ 盲区服务对账    │
                          └────────┬────────┘
                                   │
                 ┌─────────────────┴─────────────────┐
                 │                                   │
        ┌────────▼────────┐                 ┌────────▼────────┐
        │ AttackSurface   │                 │ diff_analyzer   │
        │ Explorer        │                 │ 双 dump 差异    │
        │ Binder 探针     │                 │                 │
        └─────────────────┘                 └─────────────────┘

        ase_shell：对分析与差异结果做交互式检索
```

- **静态链路**：`collector` → `java_analyzer` / `native_analyzer` → `post_analyzer`
- **实机探针**：`AttackSurfaceExplorer`（仅保留只读 `BinderProber`；原动态加载代码执行功能已废弃并移除）
- **差异分析**：对两个已完成分析的 dump 运行 `diff_analyzer`
- **交互检索**：用 `ase_shell` 按包、服务、AIDL 查询 dump

---

## 模块

| 模块 | 职责 | 文档 |
|------|------|------|
| `collector` | 真机 adb 采集固件与运行元数据（`collect.py`，含 BinderProber），或从已解包 ROM 目录树离线采集（`collect_offline.py`）；均写入 `metadata.json` 隔离来源 | [collector/README.md](collector/README.md) |
| `java_analyzer` | JADX/dexlib2 分析组件权限、Java AIDL，并导出全量 DEX 特征库 `dex_index.db` | [java_analyzer/README.md](java_analyzer/README.md) |
| `native_analyzer` | 扫描 ELF 二进制，提取 Native AIDL、backend、so、onTransact | [native_analyzer/README.md](native_analyzer/README.md) |
| `post_analyzer` | 对账实机可达服务与 Java/Native 结果，提取盲区服务 | [post_analyzer/README.md](post_analyzer/README.md) |
| `diff_analyzer` | 基于 `dex_index.db` 比较两个 dump，按契约分工输出 `diff.json`（攻击面差异：覆盖所有可能跨进程/跨边界的组件、Binder、权限、JSB 与 APEX 变化，不限于三方应用可达）、`dex_diff.db`（全量代码级类/方法/字段/内部类差异）、`resource_diff.db`（逐文件资源与 XML 差异）与 `system_config.diff`（系统属性/Flag/XML 配置 unified diff） | [diff_analyzer/README.md](diff_analyzer/README.md) |
| `ase_shell` | dump 目录交互式检索 | [ase_shell/README.md](ase_shell/README.md) |
| `AttackSurfaceExplorer` | 设备端只读 Binder 可达性探针（原动态加载代码执行功能已废弃并移除） | [AttackSurfaceExplorer/README.md](AttackSurfaceExplorer/README.md) |

---

## 环境要求

| 依赖 | 版本 | 用途 |
|------|------|------|
| Python | 3.9+ | collector、native_analyzer、post_analyzer、diff_analyzer、ase_shell |
| adb | 1.0.41+ | collector |
| JDK | 21+ | java_analyzer、AttackSurfaceExplorer 构建 |
| Gradle | 8.5+ | java_analyzer、AttackSurfaceExplorer（仓库自带 wrapper） |
| Android SDK | platform 37 / build-tools 37 | AttackSurfaceExplorer 构建 |
| c++filt / llvm-cxxfilt | 任选其一（可选） | native_analyzer 还原 C++ 方法签名 |

---

## 快速开始

### 一键全流程

```bash
# 采集 + Java + Native + 后处理 + DEX 特征库导出
./run.sh <workspace_dir>

# 对已有 dump 只做原有静态分析（Java + Native + 后处理）
./run.sh <workspace_dir> --analyze-only

# 仅导出全量 DEX 特征库（dex_index.db）
./run.sh <workspace_dir> --dex-export

# 只刷新实机可达性并重跑依赖可达服务的阶段（Java AIDL + Native + 后处理）
./run.sh <workspace_dir> --probe-only

# 只采集固件（跳过实机探针与离线分析）
./run.sh <workspace_dir> --collect-only

# 从已解包的 ROM 分区目录树离线采集并运行全量静态分析 + DEX 特征库导出
# （自动写入 metadata.json source="offline_rom"，自动开启 --ignore-registered 并跳过 post_analyzer）
./run.sh <workspace_dir> --from-rom <unpacked_rom_dir>
```

`run.sh`（Windows 下使用同参数的 `run.bat`）会自动检测设备、按需构建 Java Analyzer JAR，并依序执行各阶段。

### 常用选项

| 选项 | 说明 |
|------|------|
| `-d, --device <serial>` | 指定 adb 设备 |
| `-s / -3` | 仅系统包 / 仅第三方应用 |
| `--ase-apk <path>` | 指定 AttackSurfaceExplorer APK |
| `--from-rom <rom_dir>` | 从已解包 ROM 分区目录树离线采集（调用 `collect_offline.py`，自动开启 `--ignore-registered` 并跳过 `post_analyzer`） |
| `--ignore-registered` | 输出全部 AIDL，不按 `service_list.txt` 过滤 |
| `--skip-components` / `--skip-java` / `--skip-native` / `--skip-post` | 跳过对应阶段 |

完整参数见 `./run.sh --help`。

---

## 分步执行

```bash
# 1. 采集固件 + 实机可达性（真机模式）
cd collector
python3 collect.py -o <workspace_dir>

# 1（替代）. 从已解包 ROM 目录树离线采集（无真机，面向固件功能 diff）
# cd collector
# python3 collect_offline.py <unpacked_rom_dir> -o <workspace_dir> [--copy]

# 2. Java 层分析
cd ../java_analyzer
./gradlew shadowJar
./analyzer.sh <workspace_dir>

# 3. Native AIDL 分析
cd ../native_analyzer
python3 native_analyzer.py <workspace_dir>

# 4. 后处理：提取盲区服务
cd ../post_analyzer
python3 post_analyzer.py <workspace_dir>
```

各阶段的参数、输出格式与实现细节见对应模块 README。

### 镜像差异

```bash
python3 diff_analyzer/diff.py <baseline_dump> <candidate_dump>
# 默认输出 <candidate>/dex_diff.db 与 <candidate>/diff.json
```

差异报告结构（`schema_version: 5`）、`dex_index.db` 强校验、方法/类/包 DEX 相似度与两层 APK 资源相似度见 [diff_analyzer/README.md](diff_analyzer/README.md)。

### 设备端探针

`AttackSurfaceExplorer` 仅提供只读 `BinderProber` 服务可达性探测（由 `collector` 自动构建安装并查询）；原动态加载代码执行（`runner.py` / `ScriptExecutionService`）已废弃并移除。探针查询方式见 [AttackSurfaceExplorer/README.md](AttackSurfaceExplorer/README.md)。

---

## 目录结构

```text
.
├── run.sh                    # 一键全流程（macOS/Linux）
├── run.bat                   # 一键全流程（Windows）
├── collector/                # 固件采集 + BinderProber
├── java_analyzer/            # 组件权限 + Java AIDL + DEX 特征库导出
├── native_analyzer/          # Native AIDL 扫描
├── post_analyzer/            # 盲区服务对账
├── diff_analyzer/            # 双 dump 差异与相似度分析（DEX / 资源 / 系统配置）
├── ase_shell/                # dump 交互式检索
└── AttackSurfaceExplorer/    # 设备端只读 Binder 探针
```

---

## 输出文件

```text
<workspace>/
├── metadata.json                       # 来源隔离元数据（device / offline_rom 及能力标记）
├── packages/                           # APK（含 system/system_ext/product/vendor/odm framework JAR）
├── apex/                               # APEX 模块
├── apex_index.csv                      # APEX 包名与挂载路径
├── system/lib64/、vendor/lib64/…       # 二进制
├── service_list.txt                    # 已注册服务（仅真机）
├── accessible_services.txt             # 实机可达服务（仅真机）
├── all_comp.json                       # 全量组件
├── accessible_comp.json                # 弱权限可达组件
├── service_aidl.txt                    # Java AIDL
├── accessible_service_aidl.txt         # Java AIDL：可达子集（仅真机）
├── native_aidl.txt                     # Native AIDL
├── accessible_native_aidl.txt          # Native AIDL：可达子集（仅真机）
├── unresolved_accessible_services.txt  # 盲区服务（仅真机）
├── dex_index.db                        # 全量 DEX 特征库（SQLite）
├── dex_diff.db                         # 可选：全量包/类/函数/字段/内部类差异库（SQLite）
├── resource_diff.db                    # 可选：逐文件 APK 资源与 XML 差异库（SQLite）
├── system_config.diff                  # 可选：系统属性/Flag/XML 配置 unified diff
└── diff.json                           # 可选：攻击面镜像差异
```

---

## 文档

- [系统架构设计](ARCHITECTURE.md)
- [collector](collector/README.md)
- [java_analyzer](java_analyzer/README.md)
- [native_analyzer](native_analyzer/README.md)
- [post_analyzer](post_analyzer/README.md)
- [diff_analyzer](diff_analyzer/README.md)
- [ase_shell](ase_shell/README.md)
- [AttackSurfaceExplorer](AttackSurfaceExplorer/README.md)
