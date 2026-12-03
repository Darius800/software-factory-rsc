package factory;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;

class TextNormTest {
    @Test
    void trimsAndLowers() {
        assertEquals("hello", TextNorm.normalize("  HeLLo "));
    }

    @Test
    void rejectsNull() {
        assertThrows(IllegalArgumentException.class, () -> TextNorm.normalize(null));
    }
}
