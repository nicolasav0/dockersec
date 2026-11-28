package com.dockersec.ast;

import java.util.List;

public class StageNode {
    private final int index;
    private final InstructionNode from;
    private final List<InstructionNode> instructions;

    public StageNode(int index, InstructionNode from, List<InstructionNode> instructions) {
        this.index = index;
        this.from = from;
        this.instructions = instructions;
    }

    public int getIndex() { return index; }
    public InstructionNode getFrom() { return from; }
    public List<InstructionNode> getInstructions() { return instructions; }
}