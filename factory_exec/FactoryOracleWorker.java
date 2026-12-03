// Core-owned Java 17 driver. Expected values and verdicts stay outside this process.
import java.io.FileDescriptor;
import java.io.FileOutputStream;
import java.io.PrintStream;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

public final class FactoryOracleWorker {
    // Protocol v2 (FIX-22): one frame per line on the original stdout. Candidate
    // System.out is redirected to stderr before the target class is initialized.
    private static final String FRAME = "\n\036FACTORY-ORACLE/2 ";
    private static final int NONE = Integer.MAX_VALUE;
    // Packages whose class names a candidate class must not impersonate.
    private static final String[] PLATFORM_PACKAGES = {
        "java.lang", "java.util", "java.util.concurrent", "java.io", "java.nio", "java.nio.file",
        "java.time", "java.time.format", "java.text", "java.math", "java.net"};
    private static PrintStream protocol;

    private static void frame(String text) {
        protocol.print(FRAME + text + "\n");
        protocol.flush();
    }

    private static String quote(String value) {
        StringBuilder out = new StringBuilder("\"");
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == '"' || c == '\\') out.append('\\').append(c);
            else if (c < 32 || Character.isSurrogate(c)) out.append(String.format("\\u%04x", (int)c));
            else out.append(c);
        }
        return out.append('"').toString();
    }

    private static String scalar(Object value) {
        if (value == null) return "null";
        if (value instanceof String) return quote((String)value);
        if (value instanceof Boolean) return value.toString();
        if (value instanceof Byte || value instanceof Short || value instanceof Integer || value instanceof Long) {
            long n = ((Number)value).longValue();
            if (n < -9007199254740991L || n > 9007199254740991L)
                throw new IllegalArgumentException("non-portable number");
            return Long.toString(n);
        }
        throw new IllegalArgumentException("non-portable result");
    }

    private static String error(String what) {
        return "{\"outcome\":\"error\",\"what\":" + quote(what) + "}";
    }

    // A value without an exact JSON form is a functional result, not an error.
    private static String nonportable(String kind) {
        return "{\"outcome\":\"nonportable\",\"kind\":" + quote(kind.length() > 64 ? kind.substring(0, 64) : kind) + "}";
    }

    private static boolean platform(Class<?> type) {
        ClassLoader loader = type.getClassLoader();
        return loader == null || loader == ClassLoader.getPlatformClassLoader();
    }

    // A candidate class that reuses the simple name of a platform class is
    // reported as "~" plus its qualified name, which never matches an expectation.
    private static String exceptionName(Class<?> type) {
        String simple = type.getSimpleName();
        if (platform(type)) return simple;
        for (String name : PLATFORM_PACKAGES) {
            try {
                Class.forName(name + "." + simple, false, ClassLoader.getPlatformClassLoader());
                return "~" + type.getName();
            } catch (ClassNotFoundException | LinkageError e) {
                // Not a platform class name in this package.
            }
        }
        return simple;
    }

    private static String raises(Throwable cause) {
        StringBuilder classes = new StringBuilder("[");
        for (Class<?> type = cause.getClass(); type != null; type = type.getSuperclass()) {
            if (classes.length() > 1) classes.append(',');
            classes.append(quote(exceptionName(type)));
        }
        return "{\"outcome\":\"raises\",\"mro\":" + classes.append(']') + "}";
    }

    // Rank of a parameter type for one JSON scalar kind (0 is exact); NONE if not applicable.
    private static int rank(char kind, Class<?> type) {
        switch (kind) {
            case 's': return type == String.class ? 0 : NONE;
            case 'b': return type == boolean.class ? 0 : type == Boolean.class ? 1 : NONE;
            case 'i': return type == int.class ? 0 : type == Integer.class ? 1
                    : type == long.class ? 2 : type == Long.class ? 3 : NONE;
            case 'l': return type == long.class ? 0 : type == Long.class ? 1 : NONE;
            case 'n': return type.isPrimitive() ? NONE : type == String.class ? 0 : 1;
            default: return NONE;
        }
    }

    private static Object convert(char kind, String text, Class<?> type) {
        switch (kind) {
            case 's': return new String(Base64.getDecoder().decode(text), StandardCharsets.UTF_8);
            case 'b': return Boolean.valueOf(text);
            case 'i':
            case 'l':
                if (type == int.class || type == Integer.class) return Integer.valueOf(text);
                return Long.valueOf(text);
            default: return null;
        }
    }

    private static String invoke(String[] args) throws Exception {
        Class<?> target;
        try {
            target = Class.forName(args[0], false, FactoryOracleWorker.class.getClassLoader());
        } catch (ClassNotFoundException e) {
            return error("compiled class unavailable");
        }
        if (!Modifier.isPublic(target.getModifiers())) return error("expected a public class");
        int count = args.length - 2;
        char[] kinds = new char[count];
        String[] texts = new String[count];
        for (int i = 0; i < count; i++) {
            String token = args[i + 2];
            if (token.length() < 2 || token.charAt(1) != ':' || "sbiln".indexOf(token.charAt(0)) < 0)
                return error("invalid scalar argument");
            kinds[i] = token.charAt(0);
            texts[i] = token.substring(2);
        }
        // Deterministic overload resolution among public static methods with
        // the requested name and arity: choose the one method that is at least
        // as specific as every other applicable method for each argument.
        List<Method> applicable = new ArrayList<>();
        List<int[]> ranks = new ArrayList<>();
        for (Method method : target.getDeclaredMethods()) {
            int modifiers = method.getModifiers();
            if (!method.getName().equals(args[1]) || !Modifier.isPublic(modifiers) || !Modifier.isStatic(modifiers)
                    || method.isSynthetic() || method.isBridge() || method.isVarArgs()
                    || method.getParameterCount() != count)
                continue;
            Class<?>[] types = method.getParameterTypes();
            int[] score = new int[count];
            boolean fits = true;
            for (int i = 0; i < count && fits; i++) {
                score[i] = rank(kinds[i], types[i]);
                fits = score[i] != NONE;
            }
            if (fits) {
                applicable.add(method);
                ranks.add(score);
            }
        }
        if (applicable.isEmpty()) return "{\"outcome\":\"missing\",\"what\":\"function\"}";
        Method method = null;
        int chosen = 0;
        for (int a = 0; a < applicable.size(); a++) {
            boolean best = true;
            for (int b = 0; b < applicable.size() && best; b++) {
                for (int i = 0; i < count; i++) {
                    if (ranks.get(a)[i] > ranks.get(b)[i]) {
                        best = false;
                        break;
                    }
                }
            }
            if (best) {
                method = applicable.get(a);
                chosen++;
            }
        }
        if (chosen != 1) return error("ambiguous overload");
        Class<?>[] types = method.getParameterTypes();
        Object[] values = new Object[count];
        for (int i = 0; i < count; i++) values[i] = convert(kinds[i], texts[i], types[i]);
        // Initialize the class before invocation: a failing static initializer
        // is a load failure, like a failing import in the other workers.
        try {
            Class.forName(target.getName(), true, target.getClassLoader());
        } catch (Throwable e) {
            return error("class initialization failed");
        }
        frame("invoking");
        Object result;
        try {
            result = method.invoke(null, values);
        } catch (InvocationTargetException e) {
            return raises(e.getCause());
        }
        if (method.getReturnType() == void.class) return nonportable("void");
        try {
            return "{\"outcome\":\"return\",\"value\":" + scalar(result) + "}";
        } catch (IllegalArgumentException e) {
            return nonportable(result.getClass().getSimpleName());
        }
    }

    public static void main(String[] args) {
        protocol = new PrintStream(new FileOutputStream(FileDescriptor.out), false, StandardCharsets.UTF_8);
        System.setOut(System.err);
        String result;
        try {
            result = invoke(args);
        } catch (Throwable e) {
            result = error("invalid Java response");
        }
        frame("result " + result);
        // Exit now: threads or shutdown hooks of candidate code must not delay
        // or change a completed response.
        Runtime.getRuntime().halt(0);
    }
}
