package com.dockersec.codegen;

import com.dockersec.ast.DockerfileAST;
import com.dockersec.ast.InstructionNode;
import com.dockersec.ast.StageNode;
import com.dockersec.semantic.StageSymbolTable;

import java.util.List;
import java.util.Map;
import java.util.Set;

public class HardenedDockerfileGenerator {

    private static final Set<Integer> DANGEROUS_PORTS = Set.of(21, 22, 23, 25, 3389);

    public String generate(DockerfileAST ast, List<StageSymbolTable> symbolTables) {
        StringBuilder out = new StringBuilder();
        out.append("# ==========================================================\n");
        out.append("# Generado automaticamente por DockerSec Analyzer (Hardened)\n");
        out.append("# ==========================================================\n\n");

        List<StageNode> stages = ast.getStages();
        for (int i = 0; i < stages.size(); i++) {
            generateStage(out, stages.get(i), symbolTables.get(i), i == stages.size() - 1);
            if (i < stages.size() - 1) {
                out.append("\n");
            }
        }
        return out.toString();
    }

    private void generateStage(StringBuilder out, StageNode stage, StageSymbolTable table, boolean isFinalStage) {
        InstructionNode from = stage.getFrom();
        Map<String, String> fromMeta = from.getKeyValues();
        String image = fromMeta.get("image");
        String tag = fromMeta.getOrDefault("tag", "");
        String alias = fromMeta.getOrDefault("alias", "");

        if (tag.isEmpty() || tag.equalsIgnoreCase("latest")) {
            tag = "stable-slim";
            out.append("# [FIX DS001] Tag ':latest' o ausente reemplazado por version fija\n");
        }
        out.append("FROM ").append(image).append(":").append(tag);
        if (!alias.isEmpty()) {
            out.append(" AS ").append(alias);
        }
        out.append("\n");

        InstructionNode deferredCmd = null;
        InstructionNode deferredEntrypoint = null;

        for (InstructionNode inst : stage.getInstructions()) {
            switch (inst.getType()) {
                case WORKDIR -> {
                    String dir = inst.getArgs().getFirst();
                    if (!dir.startsWith("/")) {
                        out.append("# [FIX DS002] Ruta relativa convertida a absoluta\n");
                        dir = "/" + dir;
                    }
                    out.append("WORKDIR ").append(dir).append("\n");
                }
                case ENV, ARG -> {
                    String keyword = inst.getType().name();
                    for (Map.Entry<String, String> entry : inst.getKeyValues().entrySet()) {
                        String key = entry.getKey();
                        String value = entry.getValue();
                        if (table.getSecretKeysDetected().contains(key)) {
                            out.append("# [FIX DS003] Secreto eliminado del Dockerfile\n");
                            out.append("# ").append(keyword).append(" ").append(key).append("=<REDACTED_SECRET>\n");
                        } else {
                            out.append(keyword).append(" ").append(key).append("=\"").append(value).append("\"\n");
                        }
                    }
                }
                case ADD -> {
                    if (!inst.getArgs().isEmpty()) {
                        String src = inst.getArgs().stream()
                                .filter(arg -> !arg.startsWith("--"))
                                .findFirst().orElse("");
                        if (!src.startsWith("http://") && !src.startsWith("https://")) {
                            out.append("# [FIX DS004] ADD reemplazado por COPY\n");
                            out.append("COPY ").append(String.join(" ", inst.getArgs())).append("\n");
                        } else {
                            out.append("ADD ").append(String.join(" ", inst.getArgs())).append("\n");
                        }
                    }
                }
                case RUN -> {
                    if (!inst.getArgs().isEmpty()) {
                        String cmd = inst.getArgs().getFirst();
                        if (cmd.contains("apt-get install") &&
                                !cmd.contains("--no-install-recommends")) {
                            out.append("# [FIX DS005A] Agregado --no-install-recommends\n");
                        }
                        if (cmd.contains("apt-get install") &&
                                !cmd.contains("/var/lib/apt/lists")) {
                            out.append("# [FIX DS005B] Agregada limpieza de cache apt\n");
                        }
                        out.append("RUN ").append(hardenRunCommand(cmd)).append("\n");
                    }
                }
                case EXPOSE -> {
                    List<String> safePorts = inst.getArgs().stream().filter(port -> {
                        try {
                            int numeric = Integer.parseInt(port.split("/")[0]);
                            return numeric >= 1 && numeric <= 65535 && !DANGEROUS_PORTS.contains(numeric);
                        } catch (NumberFormatException e) {
                            return false;
                        }
                    }).toList();
                    if (safePorts.size() < inst.getArgs().size()) {
                        out.append("# [FIX DS006/DS007] Puertos invalidos o inseguros eliminados\n");
                    }
                    if (!safePorts.isEmpty()) {
                        out.append("EXPOSE ").append(String.join(" ", safePorts)).append("\n");
                    }
                }
                case COPY -> out.append("COPY ").append(String.join(" ", inst.getArgs())).append("\n");
                case USER -> out.append("USER ").append(inst.getArgs().getFirst()).append("\n");
                case CMD -> deferredCmd = inst;
                case ENTRYPOINT -> deferredEntrypoint = inst;
                default -> {}
            }
        }

        String activeUser = table.getActiveUser();
        String primaryUser = activeUser.split(":", 2)[0];
        if (isFinalStage && (primaryUser.equals("root") || primaryUser.equals("0"))) {
            out.append("\n# [FIX DS008] Creacion y activacion de usuario sin privilegios\n");
            out.append("RUN useradd --create-home --shell /bin/bash appuser\n");
            out.append("USER appuser\n");
        }

        if (deferredEntrypoint != null) {
            out.append("ENTRYPOINT ").append(formatExecOrShell(deferredEntrypoint.getArgs())).append("\n");
        }
        if (deferredCmd != null) {
            out.append("CMD ").append(formatExecOrShell(deferredCmd.getArgs())).append("\n");
        }
    }

    private String hardenRunCommand(String cmd) {
        String result = cmd;
        if (result.contains("apt-get install")) {
            if (!result.contains("--no-install-recommends")) {
                result = result.replace("apt-get install", "apt-get install --no-install-recommends");
            }
            if (!result.contains("/var/lib/apt/lists")) {
                result = result + " && rm -rf /var/lib/apt/lists/*";
            }
        }
        return result;
    }

    private String formatExecOrShell(List<String> args) {
        if (args.size() > 1) {
            List<String> quoted = args.stream().map(arg -> "\"" + arg + "\"").toList();
            return "[" + String.join(", ", quoted) + "]";
        }
        return args.isEmpty() ? "" : args.getFirst();
    }
}
