package factory;

public final class TextNorm {
    private TextNorm() {}

    public static String normalize(String value) {
        if (value == null) {
            throw new IllegalArgumentException("value must not be null");
        }
        return value.trim().toLowerCase(java.util.Locale.ROOT);
    }
}
