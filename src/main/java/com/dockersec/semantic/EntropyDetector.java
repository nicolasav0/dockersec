package com.dockersec.semantic;

import java.util.HashMap;
import java.util.Map;

public class EntropyDetector {

    private static final double ENTROPY_THRESHOLD = 4.2;
    private static final int MIN_SECRET_LENGTH = 16;

    public static double calculateShannonEntropy(String input) {
        if (input == null || input.isEmpty()) {
            return 0.0;
        }

        Map<Character, Integer> frequencies = new HashMap<>();
        for (char c : input.toCharArray()) {
            frequencies.put(c, frequencies.getOrDefault(c, 0) + 1);
        }

        double entropy = 0.0;
        int len = input.length();
        for (int count : frequencies.values()) {
            double p = (double) count / len;
            entropy -= p * (Math.log(p) / Math.log(2));
        }
        return entropy;
    }

    public static boolean isPotentialSecret(String value) {
        if (value == null || value.length() < MIN_SECRET_LENGTH) {
            return false;
        }
        // Ignorar rutas o URLs comunes para evitar falsos positivos
        if (value.startsWith("/") || value.startsWith("http://") || value.startsWith("https://")) {
            return false;
        }
        return calculateShannonEntropy(value) >= ENTROPY_THRESHOLD;
    }
}