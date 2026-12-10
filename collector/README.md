# collector

固件采集与实机 Binder 可达性探测模块，是 ASE 全流程的第一阶段。

- 通过 adb 将设备固件（APK / APEX / 二进制 / SELinux / init 等）与运行元数据 dump 到目标目录（`collect.py`）；
- 支持离线模式：从已解包的 ROM 分区目录树（`system`/`vendor`/`system_ext`/`product`/`odm`）直接构建标准 ASE workspace（`collect_offline.py`）；
- 自动构建、安装 **AttackSurfaceExplorer** release APK，调用其 `BinderProber` 生成 `accessible_services.txt`（仅真机模式）；
- 两种模式均在输出目录写入 `metadata.json`（`source: "device"` vs `"offline_rom"`），用于向 `run.sh`、`diff_analyzer` 及下游系统做硬隔离。

---

## 使用

```bash
# 真机采集
cd collector
python3 collect.py -o <output_dir> [-d <device_serial>] [-s | -3]

# 离线 ROM 目录树采集（面向固件功能 diff，无真机探针）
python3 collect_offline.py <unpacked_rom_dir> -o <output_dir> [--copy]
# 或通过根目录一键执行离线采集 + 静态分析 + dex_index.db 导出
./run.sh <output_dir> --from-rom <unpacked_rom_dir>
```

| 参数 | 说明 |
|------|------|
| `-o, --output` | 输出目录（默认当前目录） |
| `-d, --device` | adb 设备 serial（非交互选择） |
| `--ase-apk` | 探测用 AttackSurfaceExplorer APK 路径（默认自动复用/构建 `../AttackSurfaceExplorer/app/build/outputs/apk/release/app-release.apk`） |
| `--probe-only` | 仅安装 APK 并生成 `accessible_services.txt`，不 dump 固件 |
| `--skip-probe` | 跳过 Binder 可达性探针（不安装/查询 AttackSurfaceExplorer） |
| `--apex-only` | 仅 dump APEX 包并生成 `apex_index.csv` |
| `-s, --system` | 仅 dump 系统包 |
| `-3, --third-party` | 仅 dump 第三方应用（跳过 apex/binaries/selinux） |

`-s` 与 `-3` 互斥。

---

## 采集内容

| 内容 | 输出 |
|------|------|
| 包（APK） | `packages/<pkg>/` |
| APEX / Overlay | `apex/`、`overlay/` |
| 二进制 | 各分区的 `bin` / `lib(64)` / `etc`（支持非 root 自动容错拉取） |
| init 脚本 | `init/`（链接到各分区 `etc/init`） |
| SELinux / 权限策略 | `selinux/`、`permissions/` |
| 运行元数据 | `getprop.txt`、`lshal.txt`、`service_list.txt`、`accessible_services.txt`、`netstat.txt`、`settings_*.txt` |
| 来源隔离元数据 | `metadata.json`（`source: "device"` 或 `"offline_rom"` 及 `capabilities` 标记；供下游漏洞扫描器默认禁用离线 dump，同时放行固件功能 diff） |

采集完成后，`packages/` 下会按包名保存 APK（`packages/android/` 包含 `system`/`system_ext`/`product`/`vendor`/`odm` 各分区 `framework/` 下的 `.jar`/`.apk`）；`apex/` 保存 APEX 容器内容，并生成 `apex_index.csv` 记录包名与挂载路径。

---

## 离线 ROM 采集（`collect_offline.py`）

当没有真机、仅有已解包的刷机包 / ROM 分区目录树时，可使用 `collect_offline.py`（或根目录 `./run.sh <workspace> --from-rom <rom_dir>`）直接生成标准 ASE workspace，供静态分析与双固件功能 diff 使用。

### 输入目录要求

`<unpacked_rom_dir>` 需包含任意子集的分区目录：`system/`（自动识别 SAR 的 `system/system/` 布局）、`vendor/`（无独立 `odm/` 时自动回退识别 `vendor/odm/`）、`system_ext/`、`product/`、`odm/`，以及可选的顶层 `apex/`。

### 采集能力与细节

- **零额外拷贝开销**：默认使用硬链接（跨卷自动回退复制，可用 `--copy` 强制复制），不产生符号链接以兼容 `java_analyzer` / `native_analyzer`。
- **APEX 自动解包与规范命名**：自动识别压缩 `.apex` / `.capex`（含 `original_apex`），调用宿主机 `7zz`/`7z`（ext4）或 `fsck.erofs`（erofs）解包 `apex_payload.img`，优先从 `.apex` 内 `AndroidManifest.xml` 提取规范包名（与真机 `pm list packages --apex-only` 对齐），并将解包后的 `apex/*/{priv-app,app}` APK 一并归档到 `packages/`。
- **静态属性与配置**：合并各分区 `build.prop` 生成静态 `getprop.txt`，收集各分区 `bin`/`lib64`/`lib`/`etc` 及 `overlay/`。
- **来源硬隔离（`metadata.json`）**：写入 `"source": "offline_rom"` 与 `"capabilities": {"runtime_metadata": false, "binder_probe": false, ...}`。离线 dump 不含 `service_list.txt`、`accessible_services.txt`、`permissions/permissions.txt` 等真机运行时产物；`run.sh` 会自动启用 `--ignore-registered` 并跳过 `post_analyzer`，`diff_analyzer/diff.py` 也会按侧放行离线侧的运行时缺失项。

---

## 实机 Binder 服务可达性探针（BinderProber）

静态分析只能识别系统镜像中存在哪些 AIDL 接口与实现类，无法得知真实设备上厂商定制的 SELinux 策略、ioctl 规则、UID/GID 校验是否会在底层阻断三方普通应用获取系统服务。

因此 `collector` 在采集运行元数据阶段会：

1. 首次或 ASE 源码变更时，通过 Gradle wrapper 构建 AttackSurfaceExplorer release APK；
2. 使用 `adb install -r -g` 覆盖安装；
3. 调用 APK 内置的 `BinderProber`。

### 探测原理

- 以普通应用沙箱身份（`untrusted_app`，标准 App UID）通过私有 API 反射调用 `ServiceManager.getService(name)`；
- 仅探测 Binder 句柄可达性与存活性（`binder != null && binder.isBinderAlive()`）；
- **不读取 descriptor，也不主动发起 AIDL 事务方法调用**，避免探测阶段因非法传参诱发系统服务异常、死锁或崩溃。

### 结果回传

探测结果通过通用 `ContentProvider`（`content://net.wrlu.ase.probe/binder_service`）回传，并写入 `accessible_services.txt`。该文件是后续 Java/Native 分析筛选可达服务、`post_analyzer` 求盲区差集的核心基准。

### 手动查询

```bash
# 查询全部已注册服务的可达性
adb shell content query --uri content://net.wrlu.ase.probe/binder_service

# 查询指定单个服务（例如 activity）
adb shell content query --uri content://net.wrlu.ase.probe/binder_service --where "activity"
```

输出示例：

```text
Row: 0 service=DockObserver, accessible=0
Row: 1 service=SurfaceFlinger, accessible=1
Row: 2 service=SurfaceFlingerAIDL, accessible=1
```

| 字段 | 含义 |
|------|------|
| `service` | 服务注册名 |
| `accessible=1` | 当前应用沙箱能成功取得该 Binder 句柄且存活 |
| `accessible=0` | 权限受阻（SELinux/UID）或服务未注册 |

### 降级行为

在已有固件 dump 上可用 `--probe-only` 仅刷新该可达性文件。若 APK 缺失或 provider 不可用，collector 会跳过探针，此时后续分析退化为无实机验证的全量静态分析。

---

## 相关文档

- [ASE 主 README](../README.md)
- [AttackSurfaceExplorer（设备端只读 Binder 探针）](../AttackSurfaceExplorer/README.md)
- [java_analyzer](../java_analyzer/README.md)
- [native_analyzer](../native_analyzer/README.md)
- [post_analyzer](../post_analyzer/README.md)
