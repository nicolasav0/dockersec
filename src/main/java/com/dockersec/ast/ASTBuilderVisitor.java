package com.dockersec.ast;

import com.dockersec.ast.InstructionNode.Type;
import com.dockersec.parser.DockerfileBaseVisitor;
import com.dockersec.parser.DockerfileParser;
import org.antlr.v4.runtime.tree.TerminalNode;

import java.util.*;

public class ASTBuilderVisitor extends DockerfileBaseVisitor<Object> {

    private final List<StageNode> stages = new ArrayList<>();
    private InstructionNode currentFrom = null;
    private List<InstructionNode> currentInstructions = new ArrayList<>();

    public DockerfileAST build(DockerfileParser.DockerfileContext ctx) {
        visitDockerfile(ctx);
        flushStage();
        return new DockerfileAST(stages);
    }

    private void flushStage() {
        if (currentFrom != null) {
            stages.add(new StageNode(stages.size(), currentFrom, currentInstructions));
            currentFrom = null;
            currentInstructions = new ArrayList<>();
        }
    }

    @Override
    public Object visitFromInst(DockerfileParser.FromInstContext ctx) {
        flushStage();
        int line = ctx.getStart().getLine();
        Map<String, String> meta = new LinkedHashMap<>();
        meta.put("image", ctx.imageSpec().ARG_TOKEN(0).getText());
        meta.put("tag", ctx.imageSpec().ARG_TOKEN().size() > 1 ? ctx.imageSpec().ARG_TOKEN(1).getText() : "");
        TerminalNode aliasToken = ctx.ARG_TOKEN();
        meta.put("alias", aliasToken != null ? aliasToken.getText() : "");

        currentFrom = new InstructionNode(Type.FROM, line, List.of(), meta);
        return null;
    }

    @Override
    public Object visitRunInst(DockerfileParser.RunInstContext ctx) {
        String cmd = joinTokens(ctx.commandArgs().children.stream().map(c -> c.getText()).toList());
        currentInstructions.add(new InstructionNode(Type.RUN, ctx.getStart().getLine(), List.of(cmd), Map.of()));
        return null;
    }

    @Override
    public Object visitCopyInst(DockerfileParser.CopyInstContext ctx) {
        List<String> args = new ArrayList<>();
        ctx.flag().forEach(flag -> args.add(flag.getText()));
        ctx.ARG_TOKEN().forEach(arg -> args.add(arg.getText()));
        currentInstructions.add(new InstructionNode(Type.COPY, ctx.getStart().getLine(), args, Map.of()));
        return null;
    }

    @Override
    public Object visitAddInst(DockerfileParser.AddInstContext ctx) {
        List<String> args = new ArrayList<>();
        ctx.flag().forEach(flag -> args.add(flag.getText()));
        ctx.ARG_TOKEN().forEach(arg -> args.add(arg.getText()));
        currentInstructions.add(new InstructionNode(Type.ADD, ctx.getStart().getLine(), args, Map.of()));
        return null;
    }

    @Override
    public Object visitEnvInst(DockerfileParser.EnvInstContext ctx) {
        Map<String, String> vars = new LinkedHashMap<>();
        if (!ctx.envPair().isEmpty()) {
            for (var pair : ctx.envPair()) {
                String key = pair.ARG_TOKEN(0).getText();
                String val = pair.STRING() != null
                        ? stripQuotes(pair.STRING().getText())
                        : pair.ARG_TOKEN(1).getText();
                vars.put(key, val);
            }
        } else {
            String key = ctx.ARG_TOKEN(0).getText();
            String val = joinTokens(ctx.ARG_TOKEN().subList(1, ctx.ARG_TOKEN().size())
                    .stream().map(TerminalNode::getText).toList());
            vars.put(key, val);
        }
        currentInstructions.add(new InstructionNode(Type.ENV, ctx.getStart().getLine(), List.of(), vars));
        return null;
    }

    @Override
    public Object visitArgInst(DockerfileParser.ArgInstContext ctx) {
        Map<String, String> vars = new LinkedHashMap<>();
        String name = ctx.ARG_TOKEN(0).getText();
        String val = ctx.STRING() != null ? stripQuotes(ctx.STRING().getText())
                : (ctx.ARG_TOKEN().size() > 1 ? ctx.ARG_TOKEN(1).getText() : "");
        vars.put(name, val);
        currentInstructions.add(new InstructionNode(Type.ARG, ctx.getStart().getLine(), List.of(), vars));
        return null;
    }

    @Override
    public Object visitUserInst(DockerfileParser.UserInstContext ctx) {
        String user = ctx.ARG_TOKEN(0).getText();
        if (ctx.COLON() != null) {
            user += ":" + ctx.ARG_TOKEN(1).getText();
        }
        currentInstructions.add(new InstructionNode(
                Type.USER, ctx.getStart().getLine(), List.of(user), Map.of()));
        return null;
    }

    @Override
    public Object visitExposeInst(DockerfileParser.ExposeInstContext ctx) {
        List<String> ports = ctx.ARG_TOKEN().stream().map(TerminalNode::getText).toList();
        currentInstructions.add(new InstructionNode(Type.EXPOSE, ctx.getStart().getLine(), ports, Map.of()));
        return null;
    }

    @Override
    public Object visitWorkdirInst(DockerfileParser.WorkdirInstContext ctx) {
        currentInstructions.add(new InstructionNode(
                Type.WORKDIR, ctx.getStart().getLine(), List.of(ctx.ARG_TOKEN().getText()), Map.of()));
        return null;
    }

    @Override
    public Object visitCmdInst(DockerfileParser.CmdInstContext ctx) {
        List<String> args = extractExecOrShellArgs(ctx.jsonArray(), ctx.commandArgs());
        currentInstructions.add(new InstructionNode(Type.CMD, ctx.getStart().getLine(), args, Map.of()));
        return null;
    }

    @Override
    public Object visitEntrypointInst(DockerfileParser.EntrypointInstContext ctx) {
        List<String> args = extractExecOrShellArgs(ctx.jsonArray(), ctx.commandArgs());
        currentInstructions.add(new InstructionNode(Type.ENTRYPOINT, ctx.getStart().getLine(), args, Map.of()));
        return null;
    }

    private List<String> extractExecOrShellArgs(DockerfileParser.JsonArrayContext jsonCtx,
                                                DockerfileParser.CommandArgsContext cmdCtx) {
        if (jsonCtx != null) {
            return jsonCtx.STRING().stream().map(s -> stripQuotes(s.getText())).toList();
        }
        return List.of(joinTokens(cmdCtx.children.stream().map(c -> c.getText()).toList()));
    }

    private String stripQuotes(String text) {
        if (text.length() >= 2 && ((text.startsWith("\"") && text.endsWith("\"")) ||
                (text.startsWith("'") && text.endsWith("'")))) {
            return text.substring(1, text.length() - 1);
        }
        return text;
    }

    private String joinTokens(List<String> tokens) {
        return String.join(" ", tokens).replace(" = ", "=").replace(" : ", ":");
    }
}