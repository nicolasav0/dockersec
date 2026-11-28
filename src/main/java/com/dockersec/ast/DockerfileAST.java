package com.dockersec.ast;

import java.util.List;

public class DockerfileAST {
    private final List<StageNode> stages;

    public DockerfileAST(List<StageNode> stages) {
        this.stages = stages;
    }

    public List<StageNode> getStages() {
        return stages;
    }

    public String prettyPrint() {
        StringBuilder sb = new StringBuilder("DockerfileAST\n");
        for (int i = 0; i < stages.size(); i++) {
            StageNode stage = stages.get(i);
            boolean lastStage = (i == stages.size() - 1);
            String prefix = lastStage ? "└── " : "├── ";
            String childIndent = lastStage ? "    " : "│   ";

            sb.append(prefix)
                    .append("Stage #").append(stage.getIndex())
                    .append(" [").append(stage.getFrom()).append("]\n");

            List<InstructionNode> insts = stage.getInstructions();
            for (int j = 0; j < insts.size(); j++) {
                boolean lastInst = (j == insts.size() - 1);
                sb.append(childIndent)
                        .append(lastInst ? "└── " : "├── ")
                        .append(insts.get(j))
                        .append("\n");
            }
        }
        return sb.toString();
    }
}