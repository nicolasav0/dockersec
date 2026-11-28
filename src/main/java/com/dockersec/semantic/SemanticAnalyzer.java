package com.dockersec.semantic;

import com.dockersec.ast.DockerfileAST;
import com.dockersec.ast.InstructionNode;
import com.dockersec.ast.StageNode;
import com.dockersec.semantic.Diagnostic.Severity;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;

public class SemanticAnalyzer {

    private static final Set<Integer> DANGEROUS_PORTS = Set.of(21, 22, 23, 25, 3389);
    private static final List<String> SENSITIVE_KEYWORDS = List.of(
            "PASSWORD", "PASSWD", "SECRET", "TOKEN", "API_KEY", "PRIVATE_KEY", "ACCESS_KEY"
    );

    private final List<Diagnostic> diagnostics = new ArrayList<>();
    private final List<StageSymbolTable> symbolTables = new ArrayList<>();

    public void analyze(DockerfileAST ast) {
        diagnostics.clear();
        symbolTables.clear();

        List<StageNode> stages = ast.getStages();
        for (int i = 0; i < stages.size(); i++) {
            boolean isFinalStage = (i == stages.size() - 1);
            analyzeStage(stages.get(i), isFinalStage);
        }
    }

    private void analyzeStage(StageNode stage, boolean isFinalStage) {
        InstructionNode from = stage.getFrom();
        String image = from.getKeyValues().getOrDefault("image", "");
        String tag = from.getKeyValues().getOrDefault("tag", "");
        String alias = from.getKeyValues().getOrDefault("alias", "");

        StageSymbolTable table = new StageSymbolTable(stage.getIndex(), image, tag, alias);

        // REGLA DS001: Imagen base sin tag o con :latest
        if (tag.isEmpty() || tag.equalsIgnoreCase("latest")) {
            diagnostics.add(new Diagnostic(
                    Severity.WARNING, "DS001", stage.getIndex(), from.getLine(),
                    "La imagen base '" + image + "' usa tag ':latest' o no especifica versión.",
                    "Fijar una versión inmutable (ej. " + image + ":22.04 o slim)."
            ));
        }

        for (InstructionNode inst : stage.getInstructions()) {
            switch (inst.getType()) {
                case USER -> {
                    String user = inst.getArgs().getFirst();
                    table.setActiveUser(user);
                }
                case WORKDIR -> {
                    String dir = inst.getArgs().getFirst();
                    table.setWorkdir(dir);
                    if (!dir.startsWith("/")) {
                        diagnostics.add(new Diagnostic(
                                Severity.WARNING, "DS002", stage.getIndex(), inst.getLine(),
                                "WORKDIR relativo ('" + dir + "').",
                                "Usar siempre rutas absolutas en WORKDIR (ej. /app)."
                        ));
                    }
                }
                case ENV -> {
                    inst.getKeyValues().forEach((k, v) -> {
                        table.getEnvVariables().put(k, v);
                        checkSecret(table, stage.getIndex(), inst.getLine(), "ENV", k, v);
                    });
                }
                case ARG -> {
                    inst.getKeyValues().forEach((k, v) -> {
                        table.getArgVariables().put(k, v);
                        if (!v.isEmpty()) {
                            checkSecret(table, stage.getIndex(), inst.getLine(), "ARG", k, v);
                        }
                    });
                }
                case ADD -> {
                    // REGLA DS004: Preferir COPY sobre ADD para archivos locales
                    String src = inst.getArgs().getFirst();
                    if (!src.startsWith("http://") && !src.startsWith("https://")) {
                        diagnostics.add(new Diagnostic(
                                Severity.WARNING, "DS004", stage.getIndex(), inst.getLine(),
                                "Uso de ADD para copiar archivos locales ('" + src + "').",
                                "Reemplazar ADD por COPY para evitar extracción implícita de archivos."
                        ));
                    }
                }
                case RUN -> {
                    String cmd = inst.getArgs().getFirst();
                    checkRunBestPractices(stage.getIndex(), inst.getLine(), cmd);
                }
                case EXPOSE -> {
                    for (String portToken : inst.getArgs()) {
                        String numericPart = portToken.split("/")[0];
                        try {
                            int port = Integer.parseInt(numericPart);
                            if (port < 1 || port > 65535) {
                                diagnostics.add(new Diagnostic(
                                        Severity.ERROR, "DS006", stage.getIndex(), inst.getLine(),
                                        "Puerto fuera de rango válido: " + port,
                                        "Especificar un puerto TCP/UDP entre 1 y 65535."
                                ));
                            } else {
                                table.getExposedPorts().add(port);
                                if (DANGEROUS_PORTS.contains(port)) {
                                    diagnostics.add(new Diagnostic(
                                            Severity.ERROR, "DS007", stage.getIndex(), inst.getLine(),
                                            "Exposición de puerto administrativo inseguro: " + port,
                                            "Eliminar EXPOSE " + port + " del contenedor."
                                    ));
                                }
                            }
                        } catch (NumberFormatException e) {
                            diagnostics.add(new Diagnostic(
                                    Severity.ERROR, "DS006", stage.getIndex(), inst.getLine(),
                                    "Formato de puerto inválido: '" + portToken + "'",
                                    "Usar formato numérico (ej. 8080 o 8080/tcp)."
                            ));
                        }
                    }
                }
                default -> {}
            }
        }

        // REGLA DS008: Contenedor final ejecutándose como root
        String activeUser = table.getActiveUser();
        String primaryUser = activeUser.split(":", 2)[0];
        if (isFinalStage && (primaryUser.equals("root") || primaryUser.equals("0"))) {
            int lastLine = stage.getInstructions().isEmpty()
                    ? from.getLine()
                    : stage.getInstructions().getLast().getLine();
            diagnostics.add(new Diagnostic(
                    Severity.ERROR, "DS008", stage.getIndex(), lastLine,
                    "El contenedor final se ejecuta con privilegios de 'root'.",
                    "Crear un usuario sin privilegios y declararlo con 'USER appuser'."
            ));
        }

        symbolTables.add(table);
    }

    private void checkSecret(StageSymbolTable table, int stageIdx, int line, String kind, String key, String value) {
        String upperKey = key.toUpperCase();
        boolean matchesKeyword = SENSITIVE_KEYWORDS.stream().anyMatch(upperKey::contains);
        double entropy = EntropyDetector.calculateShannonEntropy(value);
        boolean highEntropy = EntropyDetector.isPotentialSecret(value);

        // REGLA DS003: Secreto hardcodeado por palabra clave o Entropía de Shannon
        if (matchesKeyword || highEntropy) {
            table.getSecretKeysDetected().add(key);
            String reason = highEntropy
                    ? String.format("alta entropía de Shannon (H = %.2f bits/char)", entropy)
                    : "nombre de variable sensible";
            diagnostics.add(new Diagnostic(
                    Severity.ERROR, "DS003", stageIdx, line,
                    "Posible secreto hardcodeado en " + kind + " '" + key + "' (" + reason + ").",
                    "Inyectar en tiempo de ejecución o usar Docker Build Secrets (--mount=type=secret)."
            ));
        }
    }

    private void checkRunBestPractices(int stageIdx, int line, String cmd) {
        // REGLA DS005: apt-get install sin limpiar caché de listas
        if (cmd.contains("apt-get install")) {
            if (!cmd.contains("--no-install-recommends")) {
                diagnostics.add(new Diagnostic(
                        Severity.INFO, "DS005A", stageIdx, line,
                        "'apt-get install' sin flag '--no-install-recommends'.",
                        "Agregar '--no-install-recommends' para reducir el tamaño de la capa."
                ));
            }
            if (!cmd.contains("/var/lib/apt/lists")) {
                diagnostics.add(new Diagnostic(
                        Severity.WARNING, "DS005B", stageIdx, line,
                        "'apt-get install' no limpia la caché en /var/lib/apt/lists/*.",
                        "Encadenar '&& rm -rf /var/lib/apt/lists/*' en la misma instrucción RUN."
                ));
            }
        }
    }

    public List<Diagnostic> getDiagnostics() { return diagnostics; }
    public List<StageSymbolTable> getSymbolTables() { return symbolTables; }
}