package com.dockersec.semantic;

public class Diagnostic {
    public enum Severity {
        ERROR, WARNING, INFO
    }

    private final Severity severity;
    private final String ruleId;
    private final int stageIndex;
    private final int line;
    private final String message;
    private final String recommendation;

    public Diagnostic(Severity severity, String ruleId, int stageIndex, int line, String message, String recommendation) {
        this.severity = severity;
        this.ruleId = ruleId;
        this.stageIndex = stageIndex;
        this.line = line;
        this.message = message;
        this.recommendation = recommendation;
    }

    public Severity getSeverity() { return severity; }
    public String getRuleId() { return ruleId; }
    public int getStageIndex() { return stageIndex; }
    public int getLine() { return line; }
    public String getMessage() { return message; }
    public String getRecommendation() { return recommendation; }

    @Override
    public String toString() {
        return String.format("[%s] (%s) Stage #%d | Línea %d: %s -> Sugerencia: %s",
                severity, ruleId, stageIndex, line, message, recommendation);
    }
}