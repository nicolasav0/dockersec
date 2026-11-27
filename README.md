# dockerSec
Static analyzer and transpiler for Dockerfiles built with Java &amp; ANTLR 4. Performs lexical, syntactic (AST), and multi-stage semantic analysis to detect security flaws (root user, :latest tags, Shannon entropy secret detection) and anti-patterns, automatically generating an optimized Dockerfile.hardened.
