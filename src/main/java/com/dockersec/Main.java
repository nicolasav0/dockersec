package com.dockersec;

import com.dockersec.ast.ASTBuilderVisitor;
import com.dockersec.ast.DockerfileAST;
import com.dockersec.parser.DockerfileLexer;
import com.dockersec.parser.DockerfileParser;
import com.dockersec.semantic.SemanticAnalyzer;
import org.antlr.v4.runtime.*;
import org.antlr.v4.runtime.tree.ParseTree;

import java.nio.file.Path;

public class Main {
    public static void main(String[] args) throws Exception {
        String filePath = args.length > 0 ? args[0] : "examples/vulnerable.Dockerfile";
        System.out.println("=== ANALIZANDO: " + filePath + " ===\n");

        // 1. FASE LÉXICA
        CharStream input = CharStreams.fromPath(Path.of(filePath));
        DockerfileLexer lexer = new DockerfileLexer(input);
        CommonTokenStream tokens = new CommonTokenStream(lexer);
        tokens.fill();

        System.out.println("--- 1. TABLA DE TOKENS ---");
        System.out.printf("%-6s %-18s %-30s%n", "LÍNEA", "TIPO TOKEN", "LEXEMA");
        System.out.println("-".repeat(56));
        for (Token token : tokens.getTokens()) {
            if (token.getType() != Token.EOF && token.getType() != DockerfileLexer.NEWLINE) {
                String tokenName = DockerfileLexer.VOCABULARY.getSymbolicName(token.getType());
                System.out.printf("%-6d %-18s %-30s%n",
                        token.getLine(), tokenName, token.getText());
            }
        }

        // 2. FASE SINTÁCTICA
        DockerfileParser parser = new DockerfileParser(tokens);
        ParseTree tree = parser.dockerfile();

        System.out.println("\n--- 2. ÁRBOL SINTÁCTICO (PARSE TREE) ---");
        if (parser.getNumberOfSyntaxErrors() > 0) {
            System.err.println("Se encontraron " + parser.getNumberOfSyntaxErrors() + " errores sintácticos.");
            return;
        }
        System.out.println(prettyPrintTree(tree, parser, "", true));

        // 3. CONSTRUCCIÓN DEL AST PROPIO
        ASTBuilderVisitor astBuilder = new ASTBuilderVisitor();
        DockerfileAST ast = astBuilder.build((DockerfileParser.DockerfileContext) tree);

        System.out.println("--- 3. ÁRBOL DE SINTAXIS ABSTRACTA (AST) ---");
        System.out.println(ast.prettyPrint());

        // 4. FASE SEMÁNTICA (TABLA DE SÍMBOLOS + REGLAS + ENTROPÍA)
        SemanticAnalyzer analyzer = new SemanticAnalyzer();
        analyzer.analyze(ast);

        System.out.println("--- 4. TABLAS DE SÍMBOLOS POR ETAPA ---");
        for (var table : analyzer.getSymbolTables()) {
            System.out.println(table.formatTable());
        }

        System.out.println("--- 5. DIAGNÓSTICO SEMÁNTICO Y DE SEGURIDAD ---");
        if (analyzer.getDiagnostics().isEmpty()) {
            System.out.println("¡Excelente! No se encontraron problemas.");
        } else {
            for (var diag : analyzer.getDiagnostics()) {
                System.out.println(diag);
            }
        }

        // 6. EXTENSION: GENERACION DE DOCKERFILE HARDENED
        com.dockersec.codegen.HardenedDockerfileGenerator generator =
                new com.dockersec.codegen.HardenedDockerfileGenerator();
        String hardenedContent = generator.generate(ast, analyzer.getSymbolTables());

        Path outputPath = Path.of(filePath + ".hardened");
        java.nio.file.Files.writeString(outputPath, hardenedContent);

        System.out.println("\n--- 6. DOCKERFILE HARDENED GENERADO (" + outputPath + ") ---");
        System.out.println(hardenedContent);
    }

    private static String prettyPrintTree(ParseTree tree, Parser parser, String indent, boolean isLast) {
        StringBuilder sb = new StringBuilder();
        sb.append(indent).append(isLast ? "└── " : "├── ");

        if (tree instanceof RuleContext ruleContext) {
            String ruleName = parser.getRuleNames()[ruleContext.getRuleIndex()];
            sb.append(ruleName).append("\n");
        } else {
            String text = tree.getText().replace("\n", "\\n");
            sb.append("'").append(text).append("'\n");
        }

        String childIndent = indent + (isLast ? "    " : "│   ");
        for (int i = 0; i < tree.getChildCount(); i++) {
            sb.append(prettyPrintTree(tree.getChild(i), parser, childIndent, i == tree.getChildCount() - 1));
        }
        return sb.toString();
    }
}