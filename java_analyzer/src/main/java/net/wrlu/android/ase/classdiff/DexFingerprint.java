package net.wrlu.android.ase.classdiff;

import com.android.tools.smali.dexlib2.iface.Annotation;
import com.android.tools.smali.dexlib2.iface.ClassDef;
import com.android.tools.smali.dexlib2.iface.ExceptionHandler;
import com.android.tools.smali.dexlib2.iface.Field;
import com.android.tools.smali.dexlib2.iface.Method;
import com.android.tools.smali.dexlib2.iface.MethodImplementation;
import com.android.tools.smali.dexlib2.iface.TryBlock;
import com.android.tools.smali.dexlib2.iface.instruction.FiveRegisterInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.Instruction;
import com.android.tools.smali.dexlib2.iface.instruction.NarrowLiteralInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.OffsetInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.RegisterRangeInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.SwitchElement;
import com.android.tools.smali.dexlib2.iface.instruction.SwitchPayload;
import com.android.tools.smali.dexlib2.iface.instruction.ThreeRegisterInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.WideLiteralInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.formats.ArrayPayload;
import com.android.tools.smali.dexlib2.iface.reference.FieldReference;
import com.android.tools.smali.dexlib2.iface.reference.MethodReference;
import com.android.tools.smali.dexlib2.iface.reference.Reference;
import com.android.tools.smali.dexlib2.iface.reference.StringReference;
import com.android.tools.smali.dexlib2.iface.reference.TypeReference;
import com.android.tools.smali.dexlib2.iface.value.ArrayEncodedValue;
import com.android.tools.smali.dexlib2.iface.value.BooleanEncodedValue;
import com.android.tools.smali.dexlib2.iface.value.ByteEncodedValue;
import com.android.tools.smali.dexlib2.iface.value.CharEncodedValue;
import com.android.tools.smali.dexlib2.iface.value.DoubleEncodedValue;
import com.android.tools.smali.dexlib2.iface.value.EncodedValue;
import com.android.tools.smali.dexlib2.iface.value.EnumEncodedValue;
import com.android.tools.smali.dexlib2.iface.value.FieldEncodedValue;
import com.android.tools.smali.dexlib2.iface.value.FloatEncodedValue;
import com.android.tools.smali.dexlib2.iface.value.IntEncodedValue;
import com.android.tools.smali.dexlib2.iface.value.LongEncodedValue;
import com.android.tools.smali.dexlib2.iface.value.MethodEncodedValue;
import com.android.tools.smali.dexlib2.iface.value.NullEncodedValue;
import com.android.tools.smali.dexlib2.iface.value.ShortEncodedValue;
import com.android.tools.smali.dexlib2.iface.value.StringEncodedValue;
import com.android.tools.smali.dexlib2.iface.value.TypeEncodedValue;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Pattern;

/**
 * Shared DEX bytecode normalization and fingerprinting utilities used by
 * {@code DexExportMain}.
 */
public final class DexFingerprint {
    private static final Pattern EXT_SYNTH_TYPE =
            Pattern.compile("L[^;]+\\$\\$ExternalSynthetic[^;]*;");
    private static final Pattern ANON_SEG = Pattern.compile("\\$\\d+(?=[$;])");
    private static final Pattern LAMBDA_METHOD = Pattern.compile("lambda\\$[^$]*\\$\\d+");
    private static final Pattern ACCESS_METHOD = Pattern.compile("access\\$\\d+");
    private static final Pattern R8_SYM = Pattern.compile("\\$r8\\$[A-Za-z0-9_$]+");
    private static final Pattern NEST_METHOD = Pattern.compile("-?\\$\\$Nest\\$[A-Za-z0-9_$]+");
    private static final Pattern OBF_ROOT_TYPE =
            Pattern.compile("^([a-z]{1,4}[0-9]*|[a-zA-Z]{1,2}[0-9]*)$");
    private static final Pattern OBF_PKG_SEG = Pattern.compile("^[a-z]{1,2}[0-9]*$");
    private static final Pattern OBF_SIMPLE_LOWER = Pattern.compile("^[a-z]{1,3}[0-9]*$");
    private static final Pattern OBF_SIMPLE_MIXED = Pattern.compile("^[a-zA-Z]{1,2}[0-9]*$");
    private static final Pattern OBF_MEMBER_IN_OBF =
            Pattern.compile("^([a-z]{1,3}[0-9]*|[a-zA-Z]{1,2}[0-9]*)$");
    private static final Pattern OBF_MEMBER_IN_KEEP =
            Pattern.compile("^([a-z]|[a-z][A-Z]|[a-z]{2,3}[0-9]+)$");

    private DexFingerprint() {}

    public static boolean isStdLibClass(String desc) {
        if (desc == null || !desc.startsWith("L") || !desc.endsWith(";")) {
            return false;
        }
        String inner = desc.substring(1, desc.length() - 1);
        return inner.startsWith("java/") || inner.startsWith("javax/")
                || inner.startsWith("kotlin/") || inner.startsWith("kotlinx/")
                || inner.startsWith("dalvik/") || inner.startsWith("org/json/")
                || inner.startsWith("org/w3c/") || inner.startsWith("org/xml/");
    }

    public static boolean isSdkOrStdLibClass(String desc) {
        if (isStdLibClass(desc)) {
            return true;
        }
        if (desc == null || !desc.startsWith("L") || !desc.endsWith(";")) {
            return false;
        }
        String inner = desc.substring(1, desc.length() - 1);
        return inner.startsWith("android/") || inner.startsWith("androidx/");
    }

    public static boolean isObfuscatedType(String desc) {
        if (desc == null || !desc.startsWith("L") || !desc.endsWith(";")
                || isStdLibClass(desc)) {
            return false;
        }
        String inner = desc.substring(1, desc.length() - 1);
        int dollar = inner.indexOf('$');
        String outer = dollar > 0 ? inner.substring(0, dollar) : inner;
        int slash = outer.lastIndexOf('/');
        if (slash < 0) {
            return OBF_ROOT_TYPE.matcher(outer).matches();
        }
        String simple = outer.substring(slash + 1);
        if (OBF_SIMPLE_LOWER.matcher(simple).matches()) {
            return true;
        }
        if (OBF_SIMPLE_MIXED.matcher(simple).matches()) {
            String[] pkgParts = outer.substring(0, slash).split("/");
            for (String seg : pkgParts) {
                if (OBF_PKG_SEG.matcher(seg).matches()) {
                    return true;
                }
            }
        }
        return false;
    }

    public static String normalizeTypeDesc(String desc) {
        return normalizeTypeDesc(desc, false);
    }

    public static String normalizeTypeDesc(String desc, boolean fuzzy) {
        if (desc == null || desc.isEmpty()) {
            return "";
        }
        int dims = 0;
        while (dims < desc.length() && desc.charAt(dims) == '[') {
            dims++;
        }
        String base = dims > 0 ? desc.substring(dims) : desc;
        boolean mask = fuzzy
                ? (base.startsWith("L") && base.endsWith(";") && !isSdkOrStdLibClass(base))
                : isObfuscatedType(base);
        if (mask) {
            return dims > 0 ? desc.substring(0, dims) + "L#OBF;" : "L#OBF;";
        }
        return desc;
    }

    public static String normalizeMemberName(String definingDesc, String name) {
        return normalizeMemberName(definingDesc, name, false);
    }

    public static String normalizeMemberName(String definingDesc, String name, boolean fuzzy) {
        if (name == null || name.equals("<init>") || name.equals("<clinit>")) {
            return name;
        }
        if (fuzzy) {
            return isSdkOrStdLibClass(definingDesc) ? name : "#obf";
        }
        if (isStdLibClass(definingDesc)) {
            return name;
        }
        if (isObfuscatedType(definingDesc)) {
            if (OBF_MEMBER_IN_OBF.matcher(name).matches()) {
                return "#obf";
            }
        } else if (OBF_MEMBER_IN_KEEP.matcher(name).matches()) {
            return "#obf";
        }
        return name;
    }

    public static String normalizedMethodKey(String definingDesc, String rawMethodKey) {
        return normalizedMethodKey(definingDesc, rawMethodKey, false);
    }

    public static String normalizedMethodKey(String definingDesc, String rawMethodKey,
                                             boolean fuzzy) {
        int lp = rawMethodKey.indexOf('(');
        int rp = rawMethodKey.lastIndexOf(')');
        if (lp <= 0 || rp < lp) {
            return rawMethodKey;
        }
        String name = normalizeMemberName(definingDesc, rawMethodKey.substring(0, lp), fuzzy);
        String paramsRaw = rawMethodKey.substring(lp + 1, rp);
        String ret = normalizeTypeDesc(rawMethodKey.substring(rp + 1), fuzzy);
        if (paramsRaw.isEmpty()) {
            return name + "()" + ret;
        }
        String[] parts = paramsRaw.split(",");
        StringBuilder sb = new StringBuilder(name).append('(');
        for (int i = 0; i < parts.length; i++) {
            if (i > 0) sb.append(',');
            sb.append(normalizeTypeDesc(parts[i], fuzzy));
        }
        return sb.append(')').append(ret).toString();
    }

    public static Map<String, String> computeMethodHashes(ClassDef classDef) {
        return computeMethodHashes(classDef, false);
    }

    public static Map<String, String> computeMethodHashes(ClassDef classDef, boolean fuzzy) {
        Map<String, String> hashes = new HashMap<>();
        for (Method method : classDef.getMethods()) {
            if (isSynthetic(method.getName())) {
                continue;
            }
            hashes.put(methodKey(method), methodBodyHash(method, fuzzy));
        }
        return hashes;
    }

    public static String classBodyHash(String definingDesc, Map<String, String> methodHashes) {
        return classBodyHash(definingDesc, methodHashes, false);
    }

    public static String classBodyHash(String definingDesc, Map<String, String> methodHashes,
                                       boolean fuzzy) {
        return sha256(classBodyCanonical(definingDesc, methodHashes, fuzzy));
    }

    public static byte[] classBodySha1(String definingDesc, Map<String, String> methodHashes,
                                       boolean fuzzy) {
        return classBodySha1(definingDesc, methodHashes, Collections.emptyMap(), fuzzy);
    }

    public static byte[] classBodySha1(String definingDesc, Map<String, String> methodHashes,
                                       Map<String, String> fieldHashes, boolean fuzzy) {
        return sha1Bytes(classBodyCanonical(definingDesc, methodHashes, fieldHashes, fuzzy));
    }

    private static String classBodyCanonical(String definingDesc, Map<String, String> methodHashes,
                                             boolean fuzzy) {
        return classBodyCanonical(definingDesc, methodHashes, Collections.emptyMap(), fuzzy);
    }

    private static String classBodyCanonical(String definingDesc, Map<String, String> methodHashes,
                                             Map<String, String> fieldHashes, boolean fuzzy) {
        List<String> entries = new ArrayList<>(methodHashes.size() + fieldHashes.size());
        for (Map.Entry<String, String> entry : methodHashes.entrySet()) {
            entries.add(normalizedMethodKey(definingDesc, entry.getKey(), fuzzy)
                    + '=' + entry.getValue());
        }
        for (Map.Entry<String, String> entry : fieldHashes.entrySet()) {
            entries.add("F:" + normalizedFieldKey(definingDesc, entry.getKey(), fuzzy)
                    + '=' + entry.getValue());
        }
        Collections.sort(entries);
        StringBuilder sb = new StringBuilder(Math.max(256, entries.size() * 64));
        for (String line : entries) {
            sb.append(line).append('\n');
        }
        return sb.toString();
    }

    private static final String JS_INTERFACE_ANNOTATION = "Landroid/webkit/JavascriptInterface;";

    public static boolean hasJavascriptInterfaceAnnotation(Method method) {
        if (method == null) {
            return false;
        }
        for (Annotation ann : method.getAnnotations()) {
            if (JS_INTERFACE_ANNOTATION.equals(ann.getType())) {
                return true;
            }
        }
        return false;
    }

    public static boolean isSyntheticField(Field field) {
        if ((field.getAccessFlags() & 0x1000) != 0) {
            return true;
        }
        String name = field.getName();
        return name == null || name.startsWith("this$") || name.startsWith("$");
    }

    public static String fieldKey(Field field) {
        return field.getName() + ":" + field.getType();
    }

    public static String normalizedFieldKey(String definingDesc, String rawFieldKey, boolean fuzzy) {
        int colon = rawFieldKey.indexOf(':');
        if (colon <= 0) {
            return rawFieldKey;
        }
        String name = normalizeMemberName(definingDesc, rawFieldKey.substring(0, colon), fuzzy);
        String type = normalizeTypeDesc(rawFieldKey.substring(colon + 1), fuzzy);
        return name + ":" + type;
    }

    public static String canonicalEncodedValue(EncodedValue val, boolean fuzzy) {
        if (val == null) {
            return "";
        }
        if (val instanceof StringEncodedValue) {
            return "S:" + ((StringEncodedValue) val).getValue();
        }
        if (val instanceof IntEncodedValue) {
            int v = ((IntEncodedValue) val).getValue();
            return isResourceId(v) ? "#RES" : "I:" + v;
        }
        if (val instanceof LongEncodedValue) {
            return "J:" + ((LongEncodedValue) val).getValue();
        }
        if (val instanceof FloatEncodedValue) {
            return "F:" + Float.floatToRawIntBits(((FloatEncodedValue) val).getValue());
        }
        if (val instanceof DoubleEncodedValue) {
            return "D:" + Double.doubleToRawLongBits(((DoubleEncodedValue) val).getValue());
        }
        if (val instanceof BooleanEncodedValue) {
            return "Z:" + ((BooleanEncodedValue) val).getValue();
        }
        if (val instanceof ByteEncodedValue) {
            return "B:" + ((ByteEncodedValue) val).getValue();
        }
        if (val instanceof ShortEncodedValue) {
            return "S8:" + ((ShortEncodedValue) val).getValue();
        }
        if (val instanceof CharEncodedValue) {
            return "C:" + (int) ((CharEncodedValue) val).getValue();
        }
        if (val instanceof TypeEncodedValue) {
            return "T:" + normalizeTypeDesc(((TypeEncodedValue) val).getValue(), fuzzy);
        }
        if (val instanceof EnumEncodedValue) {
            return "E:" + canonicalReference(((EnumEncodedValue) val).getValue(), fuzzy);
        }
        if (val instanceof FieldEncodedValue) {
            return "FD:" + canonicalReference(((FieldEncodedValue) val).getValue(), fuzzy);
        }
        if (val instanceof MethodEncodedValue) {
            return "M:" + canonicalReference(((MethodEncodedValue) val).getValue(), fuzzy);
        }
        if (val instanceof NullEncodedValue) {
            return "null";
        }
        if (val instanceof ArrayEncodedValue) {
            List<? extends EncodedValue> elems = ((ArrayEncodedValue) val).getValue();
            StringBuilder sb = new StringBuilder("[");
            for (int i = 0; i < elems.size(); i++) {
                if (i > 0) sb.append(',');
                sb.append(canonicalEncodedValue(elems.get(i), fuzzy));
            }
            return sb.append(']').toString();
        }
        return "V" + val.getValueType() + ":" + val;
    }

    /**
     * Tracks static field writes in {@code <clinit>} (including same-class static
     * helper methods called from {@code <clinit>}, up to depth 3) and instance field
     * writes in {@code <init>} (per-constructor deduplicated and ignoring bare
     * parameter passthroughs), so both literal and object-reference field initializers
     * are accurately attributed to their field.
     */
    public static Map<String, List<String>> collectFieldInitTraces(ClassDef classDef, boolean fuzzy) {
        Map<String, List<String>> traces = new HashMap<>();
        String ownerDesc = classDef.getType();
        Map<String, Method> staticHelpers = new HashMap<>();
        Method clinitMethod = null;
        List<Method> initMethods = new ArrayList<>();

        for (Method method : classDef.getMethods()) {
            String mname = method.getName();
            if ("<clinit>".equals(mname)) {
                clinitMethod = method;
            } else if ("<init>".equals(mname)) {
                initMethods.add(method);
            } else if ((method.getAccessFlags() & 0x8) != 0 && method.getImplementation() != null) {
                staticHelpers.put(methodKey(method), method);
            }
        }

        if (clinitMethod != null && clinitMethod.getImplementation() != null) {
            Set<String> visited = new HashSet<>();
            visited.add(methodKey(clinitMethod));
            traceFieldInitsInMethod(
                    ownerDesc, clinitMethod.getImplementation(), true, fuzzy,
                    traces, staticHelpers, visited, 0);
        }

        if (!initMethods.isEmpty()) {
            Map<String, TreeSet<String>> ctorDedup = new HashMap<>();
            for (Method initMethod : initMethods) {
                MethodImplementation impl = initMethod.getImplementation();
                if (impl == null) {
                    continue;
                }
                Map<String, List<String>> perCtor = new HashMap<>();
                traceFieldInitsInMethod(
                        ownerDesc, impl, false, fuzzy,
                        perCtor, Collections.emptyMap(), Collections.emptySet(), 0);
                for (Map.Entry<String, List<String>> entry : perCtor.entrySet()) {
                    List<String> toks = entry.getValue();
                    if (!toks.isEmpty()) {
                        ctorDedup.computeIfAbsent(entry.getKey(), k -> new TreeSet<>())
                                .add(String.join(";", toks));
                    }
                }
            }
            for (Map.Entry<String, TreeSet<String>> entry : ctorDedup.entrySet()) {
                for (String canonical : entry.getValue()) {
                    appendFieldToken(traces, entry.getKey(), canonical);
                }
            }
        }
        return traces;
    }

    private static final int MAX_FIELD_TRACE_TOKENS = 4096;
    private static final int MAX_REG_TOKENS = 256;
    private static final int MAX_CLINIT_HELPER_DEPTH = 3;

    private static String traceFieldInitsInMethod(String ownerDesc, MethodImplementation impl,
                                                  boolean isClinit, boolean fuzzy,
                                                  Map<String, List<String>> traces,
                                                  Map<String, Method> staticHelpers,
                                                  Set<String> visitedHelpers,
                                                  int depth) {
        Map<Integer, ArrayPayload> arrayPayloads = new HashMap<>();
        int addr = 0;
        for (Instruction insn : impl.getInstructions()) {
            if (insn instanceof ArrayPayload) {
                arrayPayloads.put(addr, (ArrayPayload) insn);
            }
            addr += insn.getCodeUnits();
        }

        Map<Integer, List<String>> regTokens = new HashMap<>();
        Map<Integer, String> regAlias = new HashMap<>();
        String lastInvokeResult = null;
        String returnExpr = null;
        addr = 0;

        for (Instruction insn : impl.getInstructions()) {
            String op = normalizeOpcode(insn.getOpcode().name);
            if (op.equals("nop")) {
                addr += insn.getCodeUnits();
                continue;
            }

            if (op.startsWith("const")) {
                if (insn instanceof OneRegisterInstruction) {
                    int reg = ((OneRegisterInstruction) insn).getRegisterA();
                    String tok = simConstToken(op, insn, fuzzy);
                    setRegToken(regTokens, reg, tok);
                    regAlias.remove(reg);
                }
            } else if (op.equals("move-result") || op.equals("move-result-wide")
                    || op.equals("move-result-object")) {
                if (insn instanceof OneRegisterInstruction) {
                    int reg = ((OneRegisterInstruction) insn).getRegisterA();
                    if (lastInvokeResult != null) {
                        setRegToken(regTokens, reg, lastInvokeResult);
                    } else {
                        regTokens.remove(reg);
                    }
                    regAlias.remove(reg);
                }
                lastInvokeResult = null;
            } else if (op.startsWith("move")) {
                if (insn instanceof TwoRegisterInstruction) {
                    int dst = ((TwoRegisterInstruction) insn).getRegisterA();
                    int src = ((TwoRegisterInstruction) insn).getRegisterB();
                    List<String> srcList = regTokens.get(src);
                    if (srcList != null) {
                        regTokens.put(dst, new ArrayList<>(srcList));
                    } else {
                        regTokens.remove(dst);
                    }
                    String alias = regAlias.get(src);
                    if (alias != null) {
                        regAlias.put(dst, alias);
                    } else {
                        regAlias.remove(dst);
                    }
                }
            } else if (op.equals("new-instance") || op.equals("new-array")) {
                if (insn instanceof OneRegisterInstruction && insn instanceof ReferenceInstruction) {
                    int reg = ((OneRegisterInstruction) insn).getRegisterA();
                    String tok = op + " " + canonicalReference(
                            ((ReferenceInstruction) insn).getReference(), fuzzy);
                    setRegToken(regTokens, reg, tok);
                    regAlias.remove(reg);
                }
            } else if (op.equals("fill-array-data")) {
                if (insn instanceof OneRegisterInstruction && insn instanceof OffsetInstruction) {
                    int reg = ((OneRegisterInstruction) insn).getRegisterA();
                    ArrayPayload payload = arrayPayloads.get(
                            addr + ((OffsetInstruction) insn).getCodeOffset());
                    if (payload != null) {
                        String tok = "fill=" + payload.getArrayElements();
                        appendRegToken(regTokens, reg, tok);
                        String alias = regAlias.get(reg);
                        if (alias != null) {
                            appendFieldToken(traces, alias, tok);
                        }
                    }
                }
            } else if (op.startsWith("aput")) {
                if (insn instanceof ThreeRegisterInstruction) {
                    ThreeRegisterInstruction tri = (ThreeRegisterInstruction) insn;
                    String tok = op + "[" + summarizeReg(regTokens, tri.getRegisterC()) + "]="
                            + summarizeReg(regTokens, tri.getRegisterA());
                    int arrReg = tri.getRegisterB();
                    appendRegToken(regTokens, arrReg, tok);
                    String alias = regAlias.get(arrReg);
                    if (alias != null) {
                        appendFieldToken(traces, alias, tok);
                    }
                }
            } else if (op.startsWith("sget") || op.startsWith("iget")) {
                if (insn instanceof OneRegisterInstruction && insn instanceof ReferenceInstruction) {
                    int reg = ((OneRegisterInstruction) insn).getRegisterA();
                    Reference ref = ((ReferenceInstruction) insn).getReference();
                    setRegToken(regTokens, reg, op + " " + canonicalReference(ref, fuzzy));
                    if (ref instanceof FieldReference) {
                        FieldReference fr = (FieldReference) ref;
                        if (ownerDesc.equals(fr.getDefiningClass())) {
                            regAlias.put(reg, fr.getName() + ":" + fr.getType());
                        } else {
                            regAlias.remove(reg);
                        }
                    } else {
                        regAlias.remove(reg);
                    }
                }
            } else if ((isClinit && op.startsWith("sput")) || (!isClinit && op.startsWith("iput"))) {
                if (insn instanceof OneRegisterInstruction && insn instanceof ReferenceInstruction) {
                    Reference ref = ((ReferenceInstruction) insn).getReference();
                    if (ref instanceof FieldReference) {
                        FieldReference fr = (FieldReference) ref;
                        if (ownerDesc.equals(fr.getDefiningClass())) {
                            int valReg = ((OneRegisterInstruction) insn).getRegisterA();
                            String fKey = fr.getName() + ":" + fr.getType();
                            List<String> expr = regTokens.get(valReg);
                            if (expr != null && !expr.isEmpty()) {
                                for (String t : expr) {
                                    appendFieldToken(traces, fKey, t);
                                }
                            } else if (isClinit) {
                                appendFieldToken(traces, fKey, op + " <arg>");
                            }
                            regAlias.put(valReg, fKey);
                        }
                    }
                }
            } else if (op.startsWith("invoke-") && insn instanceof ReferenceInstruction) {
                int[] regs = extractInvokeRegs(insn);
                Reference rawRef = ((ReferenceInstruction) insn).getReference();
                String mref = canonicalReference(rawRef, fuzzy);
                boolean isStatic = op.equals("invoke-static");
                StringBuilder call = new StringBuilder(mref).append('(');
                int argStart = isStatic ? 0 : 1;
                for (int i = argStart; i < regs.length; i++) {
                    if (i > argStart) call.append(',');
                    call.append(summarizeReg(regTokens, regs[i]));
                }
                call.append(')');
                String callStr = call.toString();
                String helperReturn = null;
                if (isClinit && isStatic && depth < MAX_CLINIT_HELPER_DEPTH
                        && rawRef instanceof MethodReference) {
                    MethodReference mr = (MethodReference) rawRef;
                    if (ownerDesc.equals(mr.getDefiningClass())) {
                        String hKey = methodRefKey(mr);
                        Method helper = staticHelpers.get(hKey);
                        if (helper != null && helper.getImplementation() != null
                                && visitedHelpers.add(hKey)) {
                            helperReturn = traceFieldInitsInMethod(
                                    ownerDesc, helper.getImplementation(), true, fuzzy,
                                    traces, staticHelpers, visitedHelpers, depth + 1);
                        }
                    }
                }
                lastInvokeResult = (helperReturn != null && !helperReturn.isEmpty())
                        ? helperReturn
                        : callStr;
                if (!isStatic && regs.length > 0) {
                    int recv = regs[0];
                    appendRegToken(regTokens, recv, callStr);
                    String alias = regAlias.get(recv);
                    if (alias != null) {
                        appendFieldToken(traces, alias, callStr);
                    }
                }
            } else if (op.equals("filled-new-array")) {
                int[] regs = extractInvokeRegs(insn);
                StringBuilder arr = new StringBuilder("filled-array(");
                for (int i = 0; i < regs.length; i++) {
                    if (i > 0) arr.append(',');
                    arr.append(summarizeReg(regTokens, regs[i]));
                }
                arr.append(')');
                lastInvokeResult = arr.toString();
            } else if (depth > 0 && (op.equals("return-object") || op.equals("return")
                    || op.equals("return-wide"))) {
                if (insn instanceof OneRegisterInstruction) {
                    int reg = ((OneRegisterInstruction) insn).getRegisterA();
                    List<String> expr = regTokens.get(reg);
                    if (expr != null && !expr.isEmpty()) {
                        returnExpr = summarizeReg(regTokens, reg);
                    }
                }
            }

            addr += insn.getCodeUnits();
        }
        return returnExpr;
    }

    private static String simConstToken(String op, Instruction insn, boolean fuzzy) {
        if (insn instanceof ReferenceInstruction) {
            return op + " " + canonicalReference(((ReferenceInstruction) insn).getReference(), fuzzy);
        }
        if (insn instanceof NarrowLiteralInstruction) {
            int lit = ((NarrowLiteralInstruction) insn).getNarrowLiteral();
            return isResourceId(lit) ? op + " #RES" : op + " #" + lit;
        }
        if (insn instanceof WideLiteralInstruction) {
            return op + " #" + ((WideLiteralInstruction) insn).getWideLiteral();
        }
        return op;
    }

    private static void setRegToken(Map<Integer, List<String>> regTokens, int reg, String tok) {
        List<String> list = new ArrayList<>(4);
        list.add(tok);
        regTokens.put(reg, list);
    }

    private static void appendRegToken(Map<Integer, List<String>> regTokens, int reg, String tok) {
        List<String> list = regTokens.computeIfAbsent(reg, k -> new ArrayList<>(4));
        if (list.size() < MAX_REG_TOKENS) {
            list.add(tok);
        }
    }

    private static void appendFieldToken(Map<String, List<String>> traces, String fKey, String tok) {
        List<String> list = traces.computeIfAbsent(fKey, k -> new ArrayList<>(8));
        if (list.size() < MAX_FIELD_TRACE_TOKENS) {
            list.add(tok);
        }
    }

    private static String summarizeReg(Map<Integer, List<String>> regTokens, int reg) {
        List<String> list = regTokens.get(reg);
        if (list == null || list.isEmpty()) {
            return "?";
        }
        if (list.size() == 1) {
            return list.get(0);
        }
        String joined = String.join(";", list);
        return joined.length() <= 256 ? joined : "H:" + toHex(sha1Bytes(joined));
    }

    private static int[] extractInvokeRegs(Instruction insn) {
        if (insn instanceof FiveRegisterInstruction) {
            FiveRegisterInstruction fri = (FiveRegisterInstruction) insn;
            int count = fri.getRegisterCount();
            int[] regs = new int[count];
            if (count > 0) regs[0] = fri.getRegisterC();
            if (count > 1) regs[1] = fri.getRegisterD();
            if (count > 2) regs[2] = fri.getRegisterE();
            if (count > 3) regs[3] = fri.getRegisterF();
            if (count > 4) regs[4] = fri.getRegisterG();
            return regs;
        }
        if (insn instanceof RegisterRangeInstruction) {
            RegisterRangeInstruction rri = (RegisterRangeInstruction) insn;
            int count = rri.getRegisterCount();
            int start = rri.getStartRegister();
            int[] regs = new int[count];
            for (int i = 0; i < count; i++) {
                regs[i] = start + i;
            }
            return regs;
        }
        return new int[0];
    }

    public static byte[] fieldValueSha1(Field field, List<String> initTrace, boolean fuzzy) {
        StringBuilder sb = new StringBuilder(128);
        sb.append(normalizeTypeDesc(field.getType(), fuzzy))
                .append('|').append(field.getAccessFlags() & ~0x1000)
                .append('|').append(canonicalEncodedValue(field.getInitialValue(), fuzzy));
        if (initTrace != null && !initTrace.isEmpty()) {
            sb.append('|');
            for (int i = 0; i < initTrace.size(); i++) {
                if (i > 0) sb.append(';');
                sb.append(initTrace.get(i));
            }
        }
        return sha1Bytes(sb.toString());
    }

    public static String methodBodyHash(Method method) {
        return methodBodyHash(method, false);
    }

    public static String methodBodyHash(Method method, boolean fuzzy) {
        String canonical = methodBodyCanonical(method, fuzzy);
        return canonical == null ? "abstract" : sha256(canonical);
    }

    public static boolean isExternalSyntheticClass(String desc) {
        return desc != null && desc.contains("$$ExternalSynthetic");
    }

    public static byte[] methodBodySha1(Method method, boolean fuzzy) {
        return methodBodySha1(method, fuzzy, Collections.emptyMap(), Collections.emptyMap());
    }

    public static byte[] methodBodySha1(Method method, boolean fuzzy,
                                        Map<String, Method> synthMethods,
                                        Map<String, List<Method>> extLambdaClasses) {
        String canonical = methodBodyCanonical(method, fuzzy);
        if (canonical == null) {
            return sha1Bytes("abstract");
        }
        if ((synthMethods != null && !synthMethods.isEmpty())
                || (extLambdaClasses != null && !extLambdaClasses.isEmpty())) {
            List<Method> folded = new ArrayList<>();
            Set<String> visited = new HashSet<>();
            visited.add(method.getDefiningClass() + "->" + methodKey(method));
            collectFoldedSynthetics(method, synthMethods, extLambdaClasses, visited, 0, folded);
            if (!folded.isEmpty()) {
                StringBuilder sb = new StringBuilder(canonical.length() + folded.size() * 256);
                sb.append(canonical);
                for (Method sm : folded) {
                    String sc = methodBodyCanonical(sm, fuzzy);
                    if (sc != null) {
                        sb.append("\nSYNTH:").append(sc);
                    }
                }
                canonical = sb.toString();
            }
        }
        return sha1Bytes(canonical);
    }

    /**
     * Computes a 128-bit SimHash over normalized instruction unigrams and bigrams
     * (excluding absolute branch target indices so insertions do not cascade).
     * Folds referenced synthetic/lambda methods into the host method's token stream.
     * Returns {@code null} for abstract/native or empty methods.
     */
    public static byte[] methodSimHash(Method method) {
        return methodSimHash(method, Collections.emptyMap(), Collections.emptyMap());
    }

    public static byte[] methodSimHash(Method method,
                                       Map<String, Method> synthMethods,
                                       Map<String, List<Method>> extLambdaClasses) {
        MethodImplementation implementation = method.getImplementation();
        if (implementation == null) {
            return null;
        }
        List<String> tokens = new ArrayList<>();
        appendSimTokens(method, tokens);
        if ((synthMethods != null && !synthMethods.isEmpty())
                || (extLambdaClasses != null && !extLambdaClasses.isEmpty())) {
            List<Method> folded = new ArrayList<>();
            Set<String> visited = new HashSet<>();
            visited.add(method.getDefiningClass() + "->" + methodKey(method));
            collectFoldedSynthetics(method, synthMethods, extLambdaClasses, visited, 0, folded);
            for (Method sm : folded) {
                appendSimTokens(sm, tokens);
            }
        }
        if (tokens.isEmpty()) {
            return null;
        }
        int[] acc = new int[128];
        for (int i = 0; i < tokens.size(); i++) {
            String tok = tokens.get(i);
            addSimHashFeature(acc, tok);
            if (i + 1 < tokens.size()) {
                addSimHashFeature(acc, tok + "\0" + tokens.get(i + 1));
            }
        }
        byte[] out = new byte[16];
        for (int b = 0; b < 128; b++) {
            if (acc[b] >= 0) {
                out[b >>> 3] |= (byte) (1 << (7 - (b & 7)));
            }
        }
        return out;
    }

    private static void appendSimTokens(Method method, List<String> tokens) {
        MethodImplementation implementation = method.getImplementation();
        if (implementation == null) {
            return;
        }
        for (Instruction instruction : implementation.getInstructions()) {
            if (!isNoiseInstruction(instruction)) {
                tokens.add(simInstructionToken(instruction));
            }
        }
    }

    private static final int MAX_SYNTH_FOLD_DEPTH = 3;

    /**
     * Collects intra-class, enclosing-class, and trackable-superclass method call
     * targets invoked by {@code method} (including calls made inside folded lambda /
     * synthetic helpers). Each returned entry is {@code [calleeClassOrNull, calleeKey]}
     * where {@code calleeClassOrNull == null} means same-class ({@code ownerDesc}).
     */
    public static List<String[]> collectMethodCallEdges(Method method, String ownerDesc,
                                                        Set<String> trackableExternalClasses,
                                                        Map<String, Method> synthMethods,
                                                        Map<String, List<Method>> extLambdaClasses) {
        List<Method> scope = new ArrayList<>();
        scope.add(method);
        if ((synthMethods != null && !synthMethods.isEmpty())
                || (extLambdaClasses != null && !extLambdaClasses.isEmpty())) {
            Set<String> visited = new HashSet<>();
            collectFoldedSynthetics(method, synthMethods, extLambdaClasses, visited, 0, scope);
        }
        String selfKey = methodKey(method);
        Set<String> seen = new HashSet<>();
        List<String[]> edges = new ArrayList<>();
        for (Method m : scope) {
            MethodImplementation impl = m.getImplementation();
            if (impl == null) {
                continue;
            }
            for (Instruction insn : impl.getInstructions()) {
                if (!(insn instanceof ReferenceInstruction)) {
                    continue;
                }
                Reference ref = ((ReferenceInstruction) insn).getReference();
                if (!(ref instanceof MethodReference)) {
                    continue;
                }
                MethodReference mr = (MethodReference) ref;
                String calleeName = mr.getName();
                if (calleeName == null || "<init>".equals(calleeName)
                        || "<clinit>".equals(calleeName) || isSynthetic(calleeName)) {
                    continue;
                }
                String defCls = mr.getDefiningClass();
                if (defCls == null) {
                    continue;
                }
                String calleeKey = methodRefKey(mr);
                if (ownerDesc.equals(defCls)) {
                    if (!selfKey.equals(calleeKey) && seen.add("\0" + calleeKey)) {
                        edges.add(new String[]{null, calleeKey});
                    }
                } else if (trackableExternalClasses != null
                        && trackableExternalClasses.contains(defCls)) {
                    if (seen.add(defCls + "\0" + calleeKey)) {
                        edges.add(new String[]{defCls, calleeKey});
                    }
                }
            }
        }
        return edges;
    }

    private static void collectFoldedSynthetics(Method method,
                                                Map<String, Method> synthMethods,
                                                Map<String, List<Method>> extLambdaClasses,
                                                Set<String> visited, int depth,
                                                List<Method> out) {
        if (depth >= MAX_SYNTH_FOLD_DEPTH) {
            return;
        }
        MethodImplementation impl = method.getImplementation();
        if (impl == null) {
            return;
        }
        for (Instruction insn : impl.getInstructions()) {
            if (!(insn instanceof ReferenceInstruction)) {
                continue;
            }
            Reference ref = ((ReferenceInstruction) insn).getReference();
            if (ref instanceof MethodReference) {
                MethodReference mr = (MethodReference) ref;
                String defCls = mr.getDefiningClass();
                String key = defCls + "->" + methodRefKey(mr);
                if (synthMethods != null) {
                    Method sm = synthMethods.get(key);
                    if (sm != null && visited.add(key)) {
                        out.add(sm);
                        collectFoldedSynthetics(sm, synthMethods, extLambdaClasses, visited, depth + 1, out);
                    }
                }
                if (extLambdaClasses != null && isExternalSyntheticClass(defCls)) {
                    List<Method> lms = extLambdaClasses.get(defCls);
                    if (lms != null) {
                        for (Method lm : lms) {
                            String lkey = defCls + "->" + methodKey(lm);
                            if (visited.add(lkey)) {
                                out.add(lm);
                                collectFoldedSynthetics(lm, synthMethods, extLambdaClasses, visited, depth + 1, out);
                            }
                        }
                    }
                }
            } else if (ref instanceof TypeReference && extLambdaClasses != null) {
                String tdesc = ((TypeReference) ref).getType();
                if (isExternalSyntheticClass(tdesc)) {
                    List<Method> lms = extLambdaClasses.get(tdesc);
                    if (lms != null) {
                        for (Method lm : lms) {
                            String lkey = tdesc + "->" + methodKey(lm);
                            if (visited.add(lkey)) {
                                out.add(lm);
                                collectFoldedSynthetics(lm, synthMethods, extLambdaClasses, visited, depth + 1, out);
                            }
                        }
                    }
                }
            }
        }
    }

    private static String simInstructionToken(Instruction instruction) {
        StringBuilder sb = new StringBuilder(normalizeOpcode(instruction.getOpcode().name));
        if (instruction instanceof ReferenceInstruction) {
            sb.append(' ').append(canonicalReference(
                    ((ReferenceInstruction) instruction).getReference(), false));
        }
        if (instruction instanceof NarrowLiteralInstruction) {
            int literal = ((NarrowLiteralInstruction) instruction).getNarrowLiteral();
            if (isResourceId(literal)) {
                sb.append(" #RES");
            } else {
                sb.append(" #").append(literal);
            }
        } else if (instruction instanceof WideLiteralInstruction) {
            sb.append(" #").append(((WideLiteralInstruction) instruction).getWideLiteral());
        }
        if (instruction instanceof OffsetInstruction) {
            sb.append(" @");
        }
        if (instruction instanceof SwitchPayload) {
            TreeSet<Integer> keys = new TreeSet<>();
            for (SwitchElement element : ((SwitchPayload) instruction).getSwitchElements()) {
                keys.add(element.getKey());
            }
            sb.append(" keys=").append(keys);
        }
        if (instruction instanceof ArrayPayload) {
            sb.append(" values=").append(((ArrayPayload) instruction).getArrayElements());
        }
        return sb.toString();
    }

    private static void addSimHashFeature(int[] acc, String feature) {
        byte[] bytes = feature.getBytes(StandardCharsets.UTF_8);
        long h1 = 0xcbf29ce484222325L;
        long h2 = 0x9e3779b97f4a7c15L;
        for (byte b : bytes) {
            long ub = b & 0xffL;
            h1 ^= ub;
            h1 *= 0x100000001b3L;
            h2 ^= ub + 0x9e3779b97f4a7c15L + (h2 << 6) + (h2 >>> 2);
        }
        h1 = mix64(h1);
        h2 = mix64(h2);
        for (int i = 0; i < 64; i++) {
            acc[i] += ((h1 >>> (63 - i)) & 1L) != 0 ? 1 : -1;
            acc[64 + i] += ((h2 >>> (63 - i)) & 1L) != 0 ? 1 : -1;
        }
    }

    private static long mix64(long z) {
        z = (z ^ (z >>> 30)) * 0xbf58476d1ce4e5b9L;
        z = (z ^ (z >>> 27)) * 0x94d049bb133111ebL;
        return z ^ (z >>> 31);
    }

    private static String methodBodyCanonical(Method method, boolean fuzzy) {
        MethodImplementation implementation = method.getImplementation();
        if (implementation == null) {
            return null;
        }
        StringBuilder sb = new StringBuilder(512);
        List<Instruction> kept = new ArrayList<>();
        List<Integer> keptAddresses = new ArrayList<>();
        TreeMap<Integer, Integer> addressToIndex = new TreeMap<>();
        int address = 0;
        for (Instruction instruction : implementation.getInstructions()) {
            if (!isNoiseInstruction(instruction)) {
                addressToIndex.put(address, kept.size());
                kept.add(instruction);
                keptAddresses.add(address);
            }
            address += instruction.getCodeUnits();
        }
        int endAddress = address;
        for (int i = 0; i < kept.size(); i++) {
            sb.append(canonicalInstruction(kept.get(i), keptAddresses.get(i),
                    addressToIndex, fuzzy)).append(';');
        }
        sb.append('\n');
        for (TryBlock<? extends ExceptionHandler> tryBlock : implementation.getTryBlocks()) {
            int start = resolveIndex(addressToIndex, tryBlock.getStartCodeAddress(),
                    endAddress, kept.size());
            int end = resolveIndex(addressToIndex,
                    tryBlock.getStartCodeAddress() + tryBlock.getCodeUnitCount(),
                    endAddress, kept.size());
            for (ExceptionHandler handler : tryBlock.getExceptionHandlers()) {
                int target = resolveIndex(addressToIndex, handler.getHandlerCodeAddress(),
                        endAddress, kept.size());
                String excType = handler.getExceptionType();
                if (fuzzy && excType != null && !excType.isEmpty()) {
                    excType = normalizeTypeDesc(excType, true);
                }
                sb.append("try ").append(start).append('-').append(end)
                        .append(" -> ").append(nullSafe(excType))
                        .append('@').append(target).append(';');
            }
        }
        return sb.toString();
    }

    public static boolean isNoiseInstruction(Instruction instruction) {
        String op = instruction.getOpcode().name;
        return op.equals("nop")
                || op.equals("move") || op.equals("move/from16") || op.equals("move/16")
                || op.equals("move-wide") || op.equals("move-wide/from16") || op.equals("move-wide/16")
                || op.equals("move-object") || op.equals("move-object/from16") || op.equals("move-object/16");
    }

    public static int resolveIndex(TreeMap<Integer, Integer> addressToIndex, int target,
                                   int endAddress, int keptSize) {
        Map.Entry<Integer, Integer> entry = addressToIndex.ceilingEntry(target);
        if (entry != null) {
            return entry.getValue();
        }
        return target >= endAddress ? keptSize : -1;
    }

    public static String normalizeOpcode(String op) {
        if (op.endsWith("/range")) {
            return op.substring(0, op.length() - 6);
        }
        if (op.endsWith("/2addr")) {
            return op.substring(0, op.length() - 6);
        }
        if (op.endsWith("/lit8") || op.endsWith("/lit16")) {
            return op.substring(0, op.lastIndexOf('/'));
        }
        if (op.equals("const-string/jumbo")) {
            return "const-string";
        }
        if (op.startsWith("goto/")) {
            return "goto";
        }
        if (op.equals("const/4") || op.equals("const/16") || op.equals("const/high16")) {
            return "const";
        }
        if (op.startsWith("const-wide/")) {
            return "const-wide";
        }
        return op;
    }

    public static boolean isResourceId(int value) {
        int pkg = (value >>> 24) & 0xFF;
        int type = (value >>> 16) & 0xFF;
        return (pkg == 0x01 || pkg == 0x7f) && type >= 0x01 && type <= 0x2f;
    }

    public static String canonicalInstruction(Instruction instruction, int address,
                                              TreeMap<Integer, Integer> addressToIndex,
                                              boolean fuzzy) {
        StringBuilder sb = new StringBuilder(normalizeOpcode(instruction.getOpcode().name));
        if (instruction instanceof ReferenceInstruction) {
            sb.append(' ').append(canonicalReference(
                    ((ReferenceInstruction) instruction).getReference(), fuzzy));
        }
        if (instruction instanceof NarrowLiteralInstruction) {
            int literal = ((NarrowLiteralInstruction) instruction).getNarrowLiteral();
            if (isResourceId(literal)) {
                sb.append(" #RES");
            } else {
                sb.append(" #").append(literal);
            }
        } else if (instruction instanceof WideLiteralInstruction) {
            sb.append(" #").append(((WideLiteralInstruction) instruction).getWideLiteral());
        }
        if (instruction instanceof OffsetInstruction) {
            int target = address + ((OffsetInstruction) instruction).getCodeOffset();
            Map.Entry<Integer, Integer> entry = addressToIndex.ceilingEntry(target);
            sb.append(" @").append(entry != null ? entry.getValue() : -1);
        }
        if (instruction instanceof SwitchPayload) {
            TreeSet<Integer> keys = new TreeSet<>();
            for (SwitchElement element : ((SwitchPayload) instruction).getSwitchElements()) {
                keys.add(element.getKey());
            }
            sb.append(" keys=").append(keys);
        }
        if (instruction instanceof ArrayPayload) {
            sb.append(" values=").append(((ArrayPayload) instruction).getArrayElements());
        }
        return sb.toString();
    }

    public static String canonicalReference(Reference reference, boolean fuzzy) {
        if (reference instanceof StringReference) {
            return "S:" + ((StringReference) reference).getString();
        }
        String raw;
        if (reference instanceof TypeReference) {
            raw = "T:" + normalizeTypeDesc(((TypeReference) reference).getType(), fuzzy);
        } else if (reference instanceof FieldReference) {
            FieldReference field = (FieldReference) reference;
            String defining = field.getDefiningClass();
            raw = "F:" + normalizeTypeDesc(defining, fuzzy) + "->"
                    + normalizeMemberName(defining, field.getName(), fuzzy) + ":"
                    + normalizeTypeDesc(field.getType(), fuzzy);
        } else if (reference instanceof MethodReference) {
            MethodReference method = (MethodReference) reference;
            String defining = method.getDefiningClass();
            List<String> params = new ArrayList<>();
            for (CharSequence param : method.getParameterTypes()) {
                params.add(normalizeTypeDesc(param.toString(), fuzzy));
            }
            raw = "M:" + normalizeTypeDesc(defining, fuzzy) + "->"
                    + normalizeMemberName(defining, method.getName(), fuzzy)
                    + "(" + String.join(",", params) + ")"
                    + normalizeTypeDesc(method.getReturnType(), fuzzy);
        } else {
            raw = reference.getClass().getSimpleName() + ":" + reference;
        }
        String normalized = EXT_SYNTH_TYPE.matcher(raw).replaceAll("L\\$\\$ExternalSynthetic;");
        normalized = ANON_SEG.matcher(normalized).replaceAll("\\$#ANON");
        normalized = LAMBDA_METHOD.matcher(normalized).replaceAll("lambda\\$");
        normalized = ACCESS_METHOD.matcher(normalized).replaceAll("access\\$");
        normalized = R8_SYM.matcher(normalized).replaceAll("\\$r8\\$");
        normalized = NEST_METHOD.matcher(normalized).replaceAll("\\$\\$Nest\\$");
        return normalized;
    }

    public static String methodKey(Method method) {
        return method.getName() + "(" + String.join(",", method.getParameterTypes()) + ")"
                + method.getReturnType();
    }

    public static String methodProto(Method method) {
        return "(" + String.join(",", method.getParameterTypes()) + ")" + method.getReturnType();
    }

    public static String methodRefKey(MethodReference method) {
        return method.getName() + "(" + String.join(",", method.getParameterTypes()) + ")"
                + method.getReturnType();
    }

    public static boolean isSynthetic(String name) {
        return name.startsWith("lambda$")
                || name.contains("$$ExternalSynthetic")
                || name.startsWith("access$")
                || name.startsWith("$r8$")
                || name.startsWith("-$$Nest$")
                || name.startsWith("$$Nest$");
    }

    public static String sha256(String text) {
        return toHex(digest("SHA-256", text));
    }

    public static byte[] sha1Bytes(String text) {
        return digest("SHA-1", text);
    }

    public static String toHex(byte[] hash) {
        StringBuilder sb = new StringBuilder(hash.length * 2);
        for (byte b : hash) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }

    private static byte[] digest(String algorithm, String text) {
        try {
            MessageDigest md = MessageDigest.getInstance(algorithm);
            return md.digest(text.getBytes(StandardCharsets.UTF_8));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    public static String nullSafe(String value) {
        return value == null ? "" : value;
    }
}
