package com.dockersec.semantic;

import java.util.*;

public class StageSymbolTable {
    private final int stageIndex;
    private final String baseImage;
    private final String baseTag;
    private final String stageAlias;
    private String activeUser = "root"; // En Docker el usuario por defecto siempre es root
    private String workdir = "/";
    private final Map<String, String> envVariables = new LinkedHashMap<>();
    private final Map<String, String> argVariables = new LinkedHashMap<>();
    private final List<Integer> exposedPorts = new ArrayList<>();
    private final Set<String> secretKeysDetected = new LinkedHashSet<>();

    public StageSymbolTable(int stageIndex, String baseImage, String baseTag, String stageAlias) {
        this.stageIndex = stageIndex;
        this.baseImage = baseImage;
        this.baseTag = baseTag;
        this.stageAlias = stageAlias;
    }

    public int getStageIndex() { return stageIndex; }
    public String getBaseImage() { return baseImage; }
    public String getBaseTag() { return baseTag; }
    public String getStageAlias() { return stageAlias; }

    public String getActiveUser() { return activeUser; }
    public void setActiveUser(String activeUser) { this.activeUser = activeUser; }

    public String getWorkdir() { return workdir; }
    public void setWorkdir(String workdir) { this.workdir = workdir; }

    public Map<String, String> getEnvVariables() { return envVariables; }
    public Map<String, String> getArgVariables() { return argVariables; }
    public List<Integer> getExposedPorts() { return exposedPorts; }
    public Set<String> getSecretKeysDetected() { return secretKeysDetected; }

    public String formatTable() {
        StringBuilder sb = new StringBuilder();
        sb.append(String.format("Tabla de Símbolos - Stage #%d (Imagen: %s:%s%s)%n",
                stageIndex,
                baseImage,
                baseTag.isEmpty() ? "<sin-tag>" : baseTag,
                stageAlias.isEmpty() ? "" : " AS " + stageAlias));
        sb.append("  • Usuario final activo : ").append(activeUser).append("\n");
        sb.append("  • Workdir final        : ").append(workdir).append("\n");
        sb.append("  • Variables ENV        : ").append(envVariables).append("\n");
        sb.append("  • Variables ARG        : ").append(argVariables).append("\n");
        sb.append("  • Puertos EXPOSE       : ").append(exposedPorts).append("\n");
        sb.append("  • Secretos marcados    : ").append(secretKeysDetected).append("\n");
        return sb.toString();
    }
}