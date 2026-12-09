# AttackSurfaceExplorer (ASE)

设备端辅助 APK，为固件攻击面分析提供**实机 Binder 服务可达性探针（BinderProber）**能力：

- **Binder 服务可达性探针（BinderProber）**：在真实设备上以普通 App 沙箱身份探测各系统服务是否对低权限开放，生成 `accessible_services.txt` 为静态分析提供过滤基准。

> [!WARNING]
> **已废弃并移除**：原「动态加载代码执行 / 动态脚本验证（`runner.py`、`ScriptExecutionService`、`AseScript`、`ScriptResultHandler`、`:runner` 进程与 `AseApplication` 全局豁免）」功能已**正式废弃并从代码中完全移除**。当前 `AttackSurfaceExplorer` 仅保留纯只读的 `BinderProber` + `DataProvider` 实机可达性探测能力。

---

## Binder 服务可达性探针（BinderProber）

### 1. 探测原理
静态分析只能判断接口定义和实现是否存在，无法得知厂商定制的 SELinux 策略、SELinux ioctl 规则以及服务端的 UID 校验是否会在运行时阻断服务获取。

AttackSurfaceExplorer 以 **APK 自身 UID（普通 untrusted_app 沙箱）** 通过反射调用 `android.os.ServiceManager.getService(name)` 获取服务：
- 仅探测能否成功获取到存活的 `IBinder` 句柄；
- **不读取 descriptor，也不主动发起 AIDL 事务调用**，最大程度避免在探测阶段触发系统服务异常或死锁；
- 探测结果通过只读 `ContentProvider` 导出。

### 2. 配合 Collector 自动工作
在运行 `collector/collect.py` 或根目录 `run.sh` 时，工具会自动构建（首次或源码变更时，通过 Gradle wrapper）并覆盖安装 release APK（`adb install -r -g`）至目标设备，自动查询该 Provider 并保存为 `accessible_services.txt`，供后续 Java / Native AIDL 分析使用。

### 3. 手动调试与查询命令

端点 URI 为 `content://net.wrlu.ase.probe/binder_service`：

```bash
# 查询全部服务
adb shell content query --uri content://net.wrlu.ase.probe/binder_service

# 查询单个服务（--where 传服务名）
adb shell content query --uri content://net.wrlu.ase.probe/binder_service --where "activity"
```

输出示例：
```text
Row: 0 service=DockObserver, accessible=0
Row: 1 service=SurfaceFlinger, accessible=1
Row: 2 service=SurfaceFlingerAIDL, accessible=1
```

| 查询方式 | 行为 |
|---|---|
| 不传 `--where` | 遍历设备 ServiceManager 中已注册的全部服务并逐个探测 |
| 传 `--where "<service_name>"` | 仅探测指定的单个服务 |

| 返回字段 | 含义 |
|---|---|
| `service` | 服务名 |
| `accessible` | `1` = 成功取到有效 `IBinder` 且存活；`0` = 无法获取（无权访问或未注册） |

---

## 权限边界

- **DataProvider**：通过 `Binder.getCallingUid()` 限制调用方，仅本应用、system(1000)、adb shell(2000) 与 root(0) 可查询。

---

## 编译与签名

仓库不提交 APK（构建产物）；`collector` 在 APK 缺失或源码更新时会自动构建并安装，也可手动构建。使用内置的 `ase-release.jks`（信息匿名化）进行签名。

> 注意：`ase-release.jks` 与其口令随仓库公开，仅用于避免 debug 签名、方便内部分发；请勿将此包作为正式对外发布产物。

手动构建：

```bash
./gradlew :app:assembleRelease
adb install -r -g app/build/outputs/apk/release/app-release.apk
```
