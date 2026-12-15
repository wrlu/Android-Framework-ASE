package net.wrlu.android.ase.components;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.reflect.TypeToken;
import net.wrlu.android.ase.jadx.JadxInstance;
import net.wrlu.android.ase.workspace.Workspace;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.io.FileReader;
import java.io.FileWriter;
import java.io.IOException;
import java.lang.reflect.Type;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

public class ComponentAnalyzer {
    private static final Logger logger = LoggerFactory.getLogger(ComponentAnalyzer.class);
    private static final Gson GSON = new GsonBuilder().setPrettyPrinting().create();
    private static final String[] TYPES = {"activity", "service", "provider", "receiver"};

    public void run(Workspace ws) throws IOException {
        File packagesDir = ws.getPackagesDir();
        if (!packagesDir.isDirectory()) {
            logger.error("packages directory not found: {}", packagesDir);
            return;
        }

        File allCompFile = ws.getOutputFile("all_comp.json");
        List<PackageInfo> baseData;
        if (allCompFile.exists()) {
            logger.info("Reuse cached {}", allCompFile.getName());
            try (FileReader fr = new FileReader(allCompFile)) {
                Type type = new TypeToken<List<PackageInfo>>() {}.getType();
                baseData = GSON.fromJson(fr, type);
            }
            if (baseData == null) {
                logger.warn("Cached file invalid, re-scan: {}", allCompFile);
                baseData = scanDir(packagesDir);
            } else if (isLegacyCache(baseData)) {
                logger.info("Cached file predates the exported/enabled flags, re-scan: {}", allCompFile);
                baseData = scanDir(packagesDir);
            }
        } else {
            baseData = scanDir(packagesDir);
        }

        // Store APK paths relative to the workspace root
        for (PackageInfo info : baseData) {
            info.filename = toRelativePath(ws.getRoot(), info.filename);
        }
        applyRuntimeComponentStates(ws, baseData);
        try (FileWriter fw = new FileWriter(allCompFile)) {
            GSON.toJson(baseData, fw);
        }

        Map<String, Object> result = analyze(baseData);

        File accessibleFile = ws.getOutputFile("accessible_comp.json");
        try (FileWriter fw = new FileWriter(accessibleFile)) {
            GSON.toJson(result, fw);
        }
        logger.info("Component analysis done: {}", accessibleFile.getAbsolutePath());
    }

    /**
     * Old all_comp.json files were written before the {@code exported} field existed and only
     * contained exported components. Any component without a value means the cache must be
     * rebuilt so the full (exported + non-exported) inventory is produced.
     */
    private static boolean isLegacyCache(List<PackageInfo> baseData) {
        for (PackageInfo info : baseData) {
            if (info.components == null) continue;
            for (Component component : info.components) {
                if (component.exported == null || component.enabled == null) {
                    return true;
                }
            }
        }
        return false;
    }

    private static final class PackageRuntimeState {
        boolean appDisabled;
        final Set<String> disabledComponents = new HashSet<>();
        final Set<String> enabledComponents = new HashSet<>();
    }

    /**
     * Apply runtime User 0 component enabled/disabled overrides from {@code component_states.json}
     * (dumped from {@code dumpsys package} on real devices). Updates {@code component.enabled}
     * in-place before writing {@code all_comp.json} and filtering {@code accessible_comp.json}.
     */
    private static void applyRuntimeComponentStates(Workspace ws, List<PackageInfo> baseData) {
        File stateFile = ws.getOutputFile("component_states.json");
        if (!stateFile.isFile()) {
            return;
        }
        Map<String, PackageRuntimeState> stateMap = new HashMap<>();
        try (FileReader fr = new FileReader(stateFile)) {
            JsonElement rootEl = JsonParser.parseReader(fr);
            if (rootEl == null || !rootEl.isJsonObject()) {
                return;
            }
            JsonObject pkgsObj = rootEl.getAsJsonObject().getAsJsonObject("packages");
            if (pkgsObj == null) {
                return;
            }
            for (Map.Entry<String, JsonElement> entry : pkgsObj.entrySet()) {
                if (!entry.getValue().isJsonObject()) continue;
                String pkg = entry.getKey();
                JsonObject obj = entry.getValue().getAsJsonObject();
                PackageRuntimeState st = new PackageRuntimeState();
                if (obj.has("app_disabled") && obj.get("app_disabled").isJsonPrimitive()) {
                    st.appDisabled = obj.get("app_disabled").getAsBoolean();
                }
                if (obj.has("disabled_components") && obj.get("disabled_components").isJsonArray()) {
                    for (JsonElement el : obj.getAsJsonArray("disabled_components")) {
                        if (el.isJsonPrimitive()) {
                            st.disabledComponents.add(normalizeComponentClass(el.getAsString(), pkg));
                        }
                    }
                }
                if (obj.has("enabled_components") && obj.get("enabled_components").isJsonArray()) {
                    for (JsonElement el : obj.getAsJsonArray("enabled_components")) {
                        if (el.isJsonPrimitive()) {
                            st.enabledComponents.add(normalizeComponentClass(el.getAsString(), pkg));
                        }
                    }
                }
                stateMap.put(pkg, st);
            }
        } catch (Exception e) {
            logger.warn("Failed to read {}: {}", stateFile.getName(), e.getMessage());
            return;
        }
        if (stateMap.isEmpty()) {
            return;
        }

        int disabledApplied = 0;
        int enabledApplied = 0;
        for (PackageInfo info : baseData) {
            if (info.packageName == null || info.components == null) continue;
            PackageRuntimeState st = stateMap.get(info.packageName);
            if (st == null) continue;
            for (Component c : info.components) {
                if (c == null || c.name == null) continue;
                if (st.appDisabled) {
                    if (!Boolean.FALSE.equals(c.enabled)) {
                        c.enabled = Boolean.FALSE;
                        disabledApplied++;
                    }
                    continue;
                }
                String cls = extractComponentClass(c.name, info.packageName);
                if (st.disabledComponents.contains(cls)) {
                    if (!Boolean.FALSE.equals(c.enabled)) {
                        c.enabled = Boolean.FALSE;
                        disabledApplied++;
                    }
                } else if (st.enabledComponents.contains(cls)) {
                    if (!Boolean.TRUE.equals(c.enabled)) {
                        c.enabled = Boolean.TRUE;
                        enabledApplied++;
                    }
                }
            }
        }
        if (disabledApplied > 0 || enabledApplied > 0) {
            logger.info("Applied runtime component_states.json: disabled={}, enabled={}",
                    disabledApplied, enabledApplied);
        }
    }

    private static String extractComponentClass(String fullName, String packageName) {
        int slash = fullName.indexOf('/');
        String cls = slash >= 0 ? fullName.substring(slash + 1) : fullName;
        String pkg = slash > 0 ? fullName.substring(0, slash) : packageName;
        return normalizeComponentClass(cls, pkg);
    }

    private static String normalizeComponentClass(String cls, String packageName) {
        if (cls == null || cls.isEmpty()) return "";
        if (packageName != null && !packageName.isEmpty()) {
            if (cls.startsWith(".")) return packageName + cls;
            if (cls.indexOf('.') < 0) return packageName + "." + cls;
        }
        return cls;
    }

    /**
     * Convert an absolute APK path to one relative to the workspace root; leave
     * non-absolute paths unchanged.
     */
    private static String toRelativePath(File root, String path) {
        if (path == null || path.isEmpty()) {
            return path;
        }
        File file = new File(path);
        if (!file.isAbsolute()) {
            return path;
        }
        try {
            return root.toPath().toAbsolutePath().normalize()
                    .relativize(file.toPath().toAbsolutePath().normalize()).toString();
        } catch (IllegalArgumentException e) {
            return path;
        }
    }

    private List<PackageInfo> scanDir(File packagesDir) {
        List<PackageInfo> baseData = new ArrayList<>();
        File[] entries = packagesDir.listFiles();
        if (entries == null) return baseData;

        for (File packageEntry : entries) {
            if (packageEntry.getName().contains("auto_generated_rro_product")) {
                logger.info("Skip auto_generated_rro_product: {}", packageEntry.getName());
                continue;
            }
            if (packageEntry.isDirectory()) {
                File[] files = packageEntry.listFiles();
                if (files == null) continue;
                for (File file : files) {
                    if (file.getName().contains("auto_generated_rro_product")) continue;
                    if (file.getName().endsWith(".apk") && file.isFile()) {
                        PackageInfo info = processApk(file);
                        if (info != null) baseData.add(info);
                    }
                }
            } else if (packageEntry.isFile() && packageEntry.getName().endsWith(".apk")) {
                PackageInfo info = processApk(packageEntry);
                if (info != null) baseData.add(info);
            }
        }
        return baseData;
    }

    private PackageInfo processApk(File apkFile) {
        logger.info("Start analysis apk file: {}", apkFile.getAbsolutePath());
        JadxInstance instance = new JadxInstance(apkFile.getAbsolutePath());
        instance.load();
        String manifest;
        try {
            manifest = instance.getManifest();
        } finally {
            instance.close();
        }
        if (manifest == null) {
            logger.warn("Failed to get manifest for {}", apkFile);
            return null;
        }
        PackageInfo info = ManifestParser.parse(manifest);
        if (info == null) return null;
        info.filename = apkFile.getAbsolutePath();
        return info;
    }

    public Map<String, Object> analyze(List<PackageInfo> baseData) {
        List<Component> allComponents = new ArrayList<>();
        List<DefinedPermission> allDefined = new ArrayList<>();
        List<String> allUses = new ArrayList<>();
        List<String> allProtected = new ArrayList<>();
        for (PackageInfo info : baseData) {
            if (info.components != null) allComponents.addAll(info.components);
            if (info.definedPermissions != null) allDefined.addAll(info.definedPermissions);
            if (info.usesPermissions != null) allUses.addAll(info.usesPermissions);
            if (info.protectedBroadcasts != null) allProtected.addAll(info.protectedBroadcasts);
        }

        Map<String, List<Map<String, Object>>> issues = initBuckets();

        for (Component component : allComponents) {
            // all_comp.json contains every component (including disabled ones); only an
            // exported, enabled component is reachable by third-party apps.
            if (Boolean.FALSE.equals(component.exported)) {
                continue;
            }
            if (Boolean.FALSE.equals(component.enabled)) {
                continue;
            }
            if ("provider".equals(component.type)) {
                // Android resolves provider permissions as: read = readPermission ?: permission,
                // write = writePermission ?: permission (explicit read/write override the generic
                // permission). Evaluate the effective permissions so a privileged android:permission
                // cannot hide a weaker explicit readPermission/writePermission.
                String effRead = firstNonEmpty(component.readPermission, component.permission);
                String effWrite = firstNonEmpty(component.writePermission, component.permission);
                String readStatus = classifyPermission(effRead, allDefined);
                String writeStatus = classifyPermission(effWrite, allDefined);

                if (isWeakPermission(readStatus) || isWeakPermission(writeStatus)) {
                    boolean undefined = "undefined".equals(readStatus) || "undefined".equals(writeStatus);
                    issues.get("provider").add(providerIssueMap(component,
                            undefined ? "undefined" : "unprivileged"));
                    continue;
                }

                if (component.pathPermission != null) {
                    boolean found = false;
                    for (PathPermission pp : component.pathPermission) {
                        String[] permKeys = {"permission", "readPermission", "writePermission"};
                        for (String key : permKeys) {
                            String val = getPathPermField(pp, key);
                            if (val != null && !val.isEmpty()) {
                                boolean defined = false;
                                boolean privileged = false;
                                for (DefinedPermission dp : allDefined) {
                                    if (dp.name != null && dp.name.equals(val)) {
                                        defined = true;
                                        if (isPermissionPrivileged(dp)) {
                                            privileged = true;
                                        } else {
                                            issues.get("provider").add(providerIssueMap(component, "unprivileged"));
                                            privileged = false;
                                        }
                                        break;
                                    }
                                }
                                if (!defined) {
                                    issues.get("provider").add(providerIssueMap(component, "undefined"));
                                }
                                if (!defined || !privileged) {
                                    found = true;
                                    break;
                                }
                            }
                        }
                        if (found) break;
                    }
                }
            } else {
                Map<String, String> status = new LinkedHashMap<>();
                status.put("permission", "blank");
                String perm = component.permission;
                if (perm != null && !perm.isEmpty()) {
                    status.put("permission", "undefined");
                    for (DefinedPermission dp : allDefined) {
                        if (dp.name != null && dp.name.equals(perm)) {
                            if (isPermissionPrivileged(dp)) {
                                status.put("permission", "privileged");
                            } else {
                                status.put("permission", "unprivileged");
                            }
                            break;
                        }
                    }
                } else {
                    status.put("permission", "unprivileged");
                }

                if ("receiver".equals(component.type)
                        && component.actions != null && !component.actions.isEmpty()) {
                    boolean hasUnprotectedAction = false;
                    for (String action : component.actions) {
                        if (!allProtected.contains(action)) {
                            hasUnprotectedAction = true;
                            break;
                        }
                    }
                    // Only skip receivers whose declared actions are all protected. Receivers with
                    // no action are still reachable through explicit intents and must be evaluated.
                    if (!hasUnprotectedAction) continue;
                }

                if ("undefined".equals(status.get("permission"))) {
                    issues.get(component.type).add(simpleIssueMap(component, "undefined"));
                } else if ("unprivileged".equals(status.get("permission"))) {
                    issues.get(component.type).add(simpleIssueMap(component, "unprivileged"));
                }
            }
        }

        return new LinkedHashMap<>(issues);
    }

    private static boolean isPermissionPrivileged(DefinedPermission dp) {
        if (dp.protectionLevel == null || dp.protectionLevel.isEmpty()) return false;
        int level = parseProtectionLevel(dp.protectionLevel);
        // signature | system | privileged | internal | preinstalled
        return (level & (0x2 | 0x10 | 0x20 | 0x40 | 0x4000)) != 0;
    }

    private static String firstNonEmpty(String primary, String fallback) {
        return (primary != null && !primary.isEmpty()) ? primary : fallback;
    }

    /**
     * Classify a permission name as {@code privileged}, {@code unprivileged} or {@code undefined}
     * (declared by the component but not defined by any collected package). A null/empty name means
     * the component is unprotected, i.e. {@code unprivileged}.
     */
    private static String classifyPermission(String name, List<DefinedPermission> allDefined) {
        if (name == null || name.isEmpty()) return "unprivileged";
        for (DefinedPermission dp : allDefined) {
            if (dp.name != null && dp.name.equals(name)) {
                return isPermissionPrivileged(dp) ? "privileged" : "unprivileged";
            }
        }
        return "undefined";
    }

    private static boolean isWeakPermission(String status) {
        return "unprivileged".equals(status) || "undefined".equals(status);
    }

    private static int parseProtectionLevel(String level) {
        String value = level.trim();
        try {
            if (value.startsWith("0x") || value.startsWith("0X")) {
                return Integer.parseInt(value.substring(2), 16);
            }
            return Integer.parseInt(value, 10);
        } catch (NumberFormatException e) {
            return mapProtectionLevelName(value);
        }
    }

    private static int mapProtectionLevelName(String name) {
        if (name == null) return 0;
        int result = 0;
        for (String part : name.toLowerCase().split("\\|")) {
            switch (part.trim()) {
                case "normal":            result |= 0;      break;
                case "dangerous":         result |= 0x1;    break;
                case "signature":         result |= 0x2;    break;
                case "signatureorsystem": result |= 0x3;    break;
                case "system":            result |= 0x10;   break;
                case "privileged":
                case "priv":              result |= 0x20;   break;
                case "internal":          result |= 0x40;   break;
                case "preinstalled":      result |= 0x4000; break;
                case "development":       result |= 0x100;  break;
                case "appop":             result |= 0x40;   break;
                default:                  break;
            }
        }
        return result;
    }

    private static String getPathPermField(PathPermission pp, String key) {
        switch (key) {
            case "permission": return pp.permission;
            case "readPermission": return pp.readPermission;
            case "writePermission": return pp.writePermission;
            default: return null;
        }
    }

    private static Map<String, List<Map<String, Object>>> initBuckets() {
        Map<String, List<Map<String, Object>>> buckets = new LinkedHashMap<>();
        for (String type : TYPES) buckets.put(type, new ArrayList<>());
        return buckets;
    }

    private static Map<String, Object> providerIssueMap(Component c, String issueType) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("type", issueType);
        m.put("name", c.name);
        m.put("writePermission", c.writePermission);
        m.put("readPermission", c.readPermission);
        m.put("permission", c.permission);
        m.put("path_permission", c.pathPermission);
        return m;
    }

    private static Map<String, Object> simpleIssueMap(Component c, String issueType) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("type", issueType);
        m.put("name", c.name);
        m.put("permission", c.permission);
        if (c.intentFilters != null) {
            m.put("intentFilters", c.intentFilters);
        }
        return m;
    }
}
