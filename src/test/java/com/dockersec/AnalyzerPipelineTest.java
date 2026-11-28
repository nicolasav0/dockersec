package com.dockersec;

import com.dockersec.ast.ASTBuilderVisitor;
import com.dockersec.ast.DockerfileAST;
import com.dockersec.codegen.HardenedDockerfileGenerator;
import com.dockersec.parser.DockerfileLexer;
import com.dockersec.parser.DockerfileParser;
import com.dockersec.semantic.EntropyDetector;
import com.dockersec.semantic.SemanticAnalyzer;
import org.antlr.v4.runtime.CharStreams;
import org.antlr.v4.runtime.CommonTokenStream;
import org.junit.jupiter.api.Test;

import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.*;

class AnalyzerPipelineTest {

    @Test
    void buildsMultiStageAstAndRetainsCopyOptions() {
        DockerfileParser parser = parserFor("""
                FROM alpine:3.20 AS builder
                COPY --from=builder /app /out
                FROM alpine:3.20 AS runtime
                USER 1000:1000
                """);

        DockerfileAST ast = new ASTBuilderVisitor().build(parser.dockerfile());

        assertEquals(0, parser.getNumberOfSyntaxErrors());
        assertEquals(2, ast.getStages().size());
        assertEquals("builder", ast.getStages().getFirst().getFrom().getKeyValues().get("alias"));
        assertEquals(
                java.util.List.of("--from=builder", "/app", "/out"),
                ast.getStages().getFirst().getInstructions().getFirst().getArgs());
        assertEquals("1000:1000", ast.getStages().getLast().getInstructions().getFirst().getArgs().getFirst());
    }

    @Test
    void reportsMalformedDockerfileSyntax() {
        DockerfileParser parser = parserFor("""
                FROM ubuntu:22.04
                ENV =value
                EXPOSE
                """);

        parser.dockerfile();

        assertTrue(parser.getNumberOfSyntaxErrors() > 0);
    }

    @Test
    void detectsSecretsInvalidPortsAndNumericRootUser() {
        DockerfileAST ast = parse("""
                FROM ubuntu:latest
                ENV API_TOKEN=0123456789abcdef0123456789abcdef
                EXPOSE 22 70000
                USER 0:0
                """);
        SemanticAnalyzer analyzer = new SemanticAnalyzer();

        analyzer.analyze(ast);

        Set<String> ruleIds = analyzer.getDiagnostics().stream()
                .map(diagnostic -> diagnostic.getRuleId())
                .collect(Collectors.toSet());
        assertTrue(ruleIds.containsAll(Set.of("DS001", "DS003", "DS006", "DS007", "DS008")));
    }

    @Test
    void entropyDetectorRecognizesHighEntropySecrets() {
        assertEquals(0.0, EntropyDetector.calculateShannonEntropy("aaaa"));
        assertTrue(EntropyDetector.isPotentialSecret("aB3$dE7#hJ2@kL5%pQ8^"));
        assertFalse(EntropyDetector.isPotentialSecret("short"));
    }

    @Test
    void hardenedOutputRedactsSecretsAndAppliesSafeDefaults() {
        DockerfileAST ast = parse("""
                FROM ubuntu:latest
                ENV DB_PASSWORD=superSecretValue123
                WORKDIR app
                RUN apt-get update && apt-get install -y curl
                EXPOSE 22 8080
                ENTRYPOINT ["python3", "app.py"]
                """);
        SemanticAnalyzer analyzer = new SemanticAnalyzer();
        analyzer.analyze(ast);

        String hardened = new HardenedDockerfileGenerator()
                .generate(ast, analyzer.getSymbolTables());

        assertFalse(hardened.contains("superSecretValue123"));
        assertTrue(hardened.contains("# ENV DB_PASSWORD=<REDACTED_SECRET>"));
        assertTrue(hardened.contains("FROM ubuntu:stable-slim"));
        assertTrue(hardened.contains("WORKDIR /app"));
        assertTrue(hardened.contains("apt-get install --no-install-recommends"));
        assertTrue(hardened.contains("rm -rf /var/lib/apt/lists/*"));
        assertFalse(hardened.contains("EXPOSE 22"));
        assertTrue(hardened.contains("EXPOSE 8080"));
        assertTrue(hardened.indexOf("USER appuser") < hardened.indexOf("ENTRYPOINT"));
        parse(hardened);
    }

    private static DockerfileAST parse(String source) {
        DockerfileParser parser = parserFor(source);
        DockerfileAST ast = new ASTBuilderVisitor().build(parser.dockerfile());
        assertEquals(0, parser.getNumberOfSyntaxErrors());
        return ast;
    }

    private static DockerfileParser parserFor(String source) {
        DockerfileLexer lexer = new DockerfileLexer(CharStreams.fromString(source));
        lexer.removeErrorListeners();
        DockerfileParser parser = new DockerfileParser(new CommonTokenStream(lexer));
        parser.removeErrorListeners();
        return parser;
    }
}
