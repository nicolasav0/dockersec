package com.dockersec.ast;

import java.util.List;
import java.util.Map;

public class InstructionNode {
    public enum Type {
        FROM, RUN, COPY, ADD, ENV, ARG, USER, EXPOSE, WORKDIR, CMD, ENTRYPOINT
    }

    private final Type type;
    private final int line;
    private final List<String> args;
    private final Map<String, String> keyValues; // Útil para ENV, ARG o metadata de FROM

    public InstructionNode(Type type, int line, List<String> args, Map<String, String> keyValues) {
        this.type = type;
        this.line = line;
        this.args = args;
        this.keyValues = keyValues;
    }

    public Type getType() { return type; }
    public int getLine() { return line; }
    public List<String> getArgs() { return args; }
    public Map<String, String> getKeyValues() { return keyValues; }

    @Override
    public String toString() {
        if (!keyValues.isEmpty()) {
            return type + " (línea " + line + "): " + keyValues;
        }
        return type + " (línea " + line + "): " + args;
    }
}