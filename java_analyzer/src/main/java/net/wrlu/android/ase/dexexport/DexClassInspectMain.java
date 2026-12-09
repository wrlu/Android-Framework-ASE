package net.wrlu.android.ase.dexexport;

import com.android.tools.smali.dexlib2.Opcodes;
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile;
import com.android.tools.smali.dexlib2.iface.ClassDef;
import com.android.tools.smali.dexlib2.iface.Field;
import com.android.tools.smali.dexlib2.iface.Method;
import com.android.tools.smali.dexlib2.iface.MethodImplementation;
import com.android.tools.smali.dexlib2.iface.instruction.Instruction;
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction;
import com.android.tools.smali.dexlib2.iface.reference.Reference;
import com.android.tools.smali.dexlib2.iface.reference.StringReference;
import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.reflect.TypeToken;
import net.wrlu.android.ase.classdiff.DexFingerprint;

import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.lang.reflect.Type;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * On-demand plaintext diff inspector for changed classes in {@code dex_diff.db}.
 *
 * <p>Extracts exact plaintext {@code strings_added} / {@code strings_removed} and
 * {@code fields} ({@code added} / {@code removed} / {@code changed} with literal values
 * and {@code <clinit>}/{@code <init>} initializer tokens) directly from baseline and
 * candidate APK/JAR containers without bloating {@code dex_index.db}.</p>
 *
 * <p>Modes:</p>
 * <ul>
 *   <li>Single: {@code DexClassInspectMain <container_a> <desc_a> <container_b> <desc_b>}</li>
 *   <li>Batch:  {@code DexClassInspectMain --batch} (reads JSON array of request objects from stdin)</li>
 * </ul>
 */
public final class DexClassInspectMain {
    private static final Opcodes DEX_OPCODES = Opcodes.forApi(35);
    private static final Pattern ROOT_DEX_ENTRY = Pattern.compile("classes\\d*\\.dex");
    private static final Gson GSON = new GsonBuilder().disableHtmlEscaping().create();

    public static void main(String[] args) throws Exception {
        if (args.length == 1 && "--batch".equals(args[0])) {
            Type listType = new TypeToken<List<InspectRequest>>() {}.getType();
            List<InspectRequest> requests;
            try (InputStreamReader reader = new InputStreamReader(System.in, StandardCharsets.UTF_8)) {
                requests = GSON.fromJson(reader, listType);
            }
            if (requests == null) {
                requests = Collections.emptyList();
            }
            Map<String, List<DexBackedDexFile>> dexCache = new HashMap<>();
            List<Map<String, Object>> results = new ArrayList<>(requests.size());
            for (InspectRequest req : requests) {
                results.add(inspectPair(
                        req.container_a, req.desc_a, req.container_b, req.desc_b, dexCache));
            }
            System.out.println(GSON.toJson(results));
            return;
        }
        if (args.length < 4) {
            System.err.println(
                    "Usage: DexClassInspectMain <container_a|-> <desc_a|-> <container_b|-> <desc_b|->\n"
                            + "   or: DexClassInspectMain --batch");
            System.exit(2);
        }
        Map<String, List<DexBackedDexFile>> dexCache = new HashMap<>();
        Map<String, Object> out = inspectPair(
                normArg(args[0]), normArg(args[1]), normArg(args[2]), normArg(args[3]), dexCache);
        System.out.println(GSON.toJson(out));
    }

    private static String normArg(String s) {
        return (s == null || s.isEmpty() || "-".equals(s)) ? null : s;
    }

    private static Map<String, Object> inspectPair(String containerA, String descA,
                                                   String containerB, String descB,
                                                   Map<String, List<DexBackedDexFile>> dexCache) {
        ClassSnapshot snapA = (containerA != null && descA != null)
                ? extractClassSnapshot(containerA, descA, dexCache) : null;
        ClassSnapshot snapB = (containerB != null && descB != null)
                ? extractClassSnapshot(containerB, descB, dexCache) : null;

        Set<String> strA = snapA != null ? snapA.strings : Collections.emptySet();
        Set<String> strB = snapB != null ? snapB.strings : Collections.emptySet();
        List<String> stringsAdded = new ArrayList<>();
        for (String s : strB) {
            if (!strA.contains(s)) {
                stringsAdded.add(s);
            }
        }
        List<String> stringsRemoved = new ArrayList<>();
        for (String s : strA) {
            if (!strB.contains(s)) {
                stringsRemoved.add(s);
            }
        }

        Map<String, FieldSnapshot> fieldsA = snapA != null ? snapA.fields : Collections.emptyMap();
        Map<String, FieldSnapshot> fieldsB = snapB != null ? snapB.fields : Collections.emptyMap();
        TreeSet<String> allFieldNames = new TreeSet<>();
        allFieldNames.addAll(fieldsA.keySet());
        allFieldNames.addAll(fieldsB.keySet());

        List<Map<String, Object>> fieldsAdded = new ArrayList<>();
        List<Map<String, Object>> fieldsRemoved = new ArrayList<>();
        List<Map<String, Object>> fieldsChanged = new ArrayList<>();

        for (String fname : allFieldNames) {
            FieldSnapshot fa = fieldsA.get(fname);
            FieldSnapshot fb = fieldsB.get(fname);
            if (fb != null && fa == null) {
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("name", fname);
                m.put("type", fb.typeDesc);
                if (!fb.literal.isEmpty()) {
                    m.put("value", fb.literal);
                }
                if (!fb.tokens.isEmpty()) {
                    m.put("tokens", fb.tokens);
                }
                fieldsAdded.add(m);
            } else if (fa != null && fb == null) {
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("name", fname);
                m.put("type", fa.typeDesc);
                if (!fa.literal.isEmpty()) {
                    m.put("value", fa.literal);
                }
                if (!fa.tokens.isEmpty()) {
                    m.put("tokens", fa.tokens);
                }
                fieldsRemoved.add(m);
            } else if (fa != null && fb != null && !fa.equals(fb)) {
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("name", fname);
                m.put("type", fb.typeDesc);
                if (!fa.typeDesc.equals(fb.typeDesc)) {
                    m.put("old_type", fa.typeDesc);
                }
                if (!fa.literal.equals(fb.literal)) {
                    m.put("old_value", fa.literal);
                    m.put("new_value", fb.literal);
                }
                if (!fa.tokens.equals(fb.tokens)) {
                    List<String> addedToks = multisetDiff(fb.tokens, fa.tokens);
                    List<String> removedToks = multisetDiff(fa.tokens, fb.tokens);
                    m.put("added_tokens", addedToks);
                    m.put("removed_tokens", removedToks);
                }
                fieldsChanged.add(m);
            }
        }

        Map<String, Object> fieldsOut = new LinkedHashMap<>();
        fieldsOut.put("added", fieldsAdded);
        fieldsOut.put("removed", fieldsRemoved);
        fieldsOut.put("changed", fieldsChanged);

        Map<String, Object> res = new LinkedHashMap<>();
        res.put("desc", descB != null ? descB : descA);
        res.put("old_desc", (descA != null && !descA.equals(descB)) ? descA : null);
        res.put("found_a", snapA != null);
        res.put("found_b", snapB != null);
        res.put("strings_added", stringsAdded);
        res.put("strings_removed", stringsRemoved);
        res.put("fields", fieldsOut);
        return res;
    }

    private static List<String> multisetDiff(List<String> target, List<String> subtract) {
        Map<String, Integer> counts = new HashMap<>();
        for (String s : subtract) {
            counts.merge(s, 1, Integer::sum);
        }
        List<String> out = new ArrayList<>();
        for (String s : target) {
            Integer c = counts.get(s);
            if (c != null && c > 0) {
                counts.put(s, c - 1);
            } else {
                out.add(s);
            }
        }
        return out;
    }

    private static ClassSnapshot extractClassSnapshot(String containerPathStr, String targetDesc,
                                                      Map<String, List<DexBackedDexFile>> dexCache) {
        List<DexBackedDexFile> dexes = loadDexesCached(containerPathStr, dexCache);
        if (dexes.isEmpty()) {
            return null;
        }
        ClassDef found = null;
        for (DexBackedDexFile dex : dexes) {
            for (ClassDef cd : dex.getClasses()) {
                if (targetDesc.equals(cd.getType())) {
                    found = cd;
                    break;
                }
            }
            if (found != null) {
                break;
            }
        }
        if (found == null) {
            return null;
        }

        TreeSet<String> strings = new TreeSet<>();
        for (Method method : found.getMethods()) {
            MethodImplementation impl = method.getImplementation();
            if (impl == null) {
                continue;
            }
            for (Instruction insn : impl.getInstructions()) {
                if (insn instanceof ReferenceInstruction) {
                    Reference ref = ((ReferenceInstruction) insn).getReference();
                    if (ref instanceof StringReference) {
                        String s = ((StringReference) ref).getString();
                        if (s != null && !s.isEmpty()) {
                            strings.add(s);
                        }
                    }
                }
            }
        }

        Map<String, List<String>> traces = DexFingerprint.collectFieldInitTraces(found, false);
        Map<String, FieldSnapshot> fields = new TreeMap<>();
        for (Field field : found.getFields()) {
            if (DexFingerprint.isSyntheticField(field)) {
                continue;
            }
            String fKey = DexFingerprint.fieldKey(field);
            String lit = DexFingerprint.canonicalEncodedValue(field.getInitialValue(), false);
            List<String> toks = traces.getOrDefault(fKey, Collections.emptyList());
            fields.put(field.getName(), new FieldSnapshot(field.getType(), lit, toks));
        }
        return new ClassSnapshot(strings, fields);
    }

    private static List<DexBackedDexFile> loadDexesCached(String containerPathStr,
                                                          Map<String, List<DexBackedDexFile>> dexCache) {
        List<DexBackedDexFile> cached = dexCache.get(containerPathStr);
        if (cached != null) {
            return cached;
        }
        List<DexBackedDexFile> loaded = new ArrayList<>();
        Path path = Paths.get(containerPathStr);
        if (Files.isRegularFile(path)) {
            try {
                for (DexExportMain.NamedDexEntry entry
                        : DexExportMain.loadContainerDexEntries(path, containerPathStr)) {
                    loaded.add(entry.dexFile);
                }
            } catch (IOException ignored) {
                // unreadable container
            }
        }
        dexCache.put(containerPathStr, loaded);
        return loaded;
    }

    private static final class InspectRequest {
        String container_a;
        String desc_a;
        String container_b;
        String desc_b;
    }

    private static final class ClassSnapshot {
        final TreeSet<String> strings;
        final Map<String, FieldSnapshot> fields;

        ClassSnapshot(TreeSet<String> strings, Map<String, FieldSnapshot> fields) {
            this.strings = strings;
            this.fields = fields;
        }
    }

    private static final class FieldSnapshot {
        final String typeDesc;
        final String literal;
        final List<String> tokens;

        FieldSnapshot(String typeDesc, String literal, List<String> tokens) {
            this.typeDesc = typeDesc;
            this.literal = literal != null ? literal : "";
            this.tokens = tokens != null ? tokens : Collections.emptyList();
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) return true;
            if (!(o instanceof FieldSnapshot)) return false;
            FieldSnapshot that = (FieldSnapshot) o;
            return typeDesc.equals(that.typeDesc)
                    && literal.equals(that.literal)
                    && tokens.equals(that.tokens);
        }

        @Override
        public int hashCode() {
            int h = typeDesc.hashCode();
            h = 31 * h + literal.hashCode();
            h = 31 * h + tokens.hashCode();
            return h;
        }
    }
}
