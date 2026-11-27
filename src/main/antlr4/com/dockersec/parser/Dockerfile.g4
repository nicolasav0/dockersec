grammar Dockerfile;

// ================= REGLAS SINTÁCTICAS (PARSER) =================

dockerfile
    : (instruction | NEWLINE)* EOF
    ;

instruction
    : fromInst
    | runInst
    | copyInst
    | addInst
    | envInst
    | argInst
    | userInst
    | exposeInst
    | workdirInst
    | cmdInst
    | entrypointInst
    ;

fromInst
    : FROM flag* imageSpec (AS ID)?
    ;

imageSpec
    : ARG_TOKEN (COLON ARG_TOKEN)?
    ;

runInst
    : RUN commandArgs
    ;

copyInst
    : COPY flag* ARG_TOKEN+
    ;

addInst
    : ADD flag* ARG_TOKEN+
    ;

envInst
    : ENV envPair+
    | ENV ARG_TOKEN ARG_TOKEN+
    ;

envPair
    : ARG_TOKEN EQUALS (ARG_TOKEN | STRING)
    ;

argInst
    : ARG ARG_TOKEN (EQUALS (ARG_TOKEN | STRING))?
    ;

userInst
    : USER ARG_TOKEN
    ;

exposeInst
    : EXPOSE ARG_TOKEN+
    ;

workdirInst
    : WORKDIR ARG_TOKEN
    ;

cmdInst
    : CMD (jsonArray | commandArgs)
    ;

entrypointInst
    : ENTRYPOINT (jsonArray | commandArgs)
    ;

flag
    : FLAG
    ;

jsonArray
    : LBRACK STRING (COMMA STRING)* RBRACK
    ;

commandArgs
    : (ARG_TOKEN | STRING | EQUALS | COLON | LBRACK | RBRACK | COMMA)+
    ;

// ================= REGLAS LÉXICAS (LEXER) =================

FROM       : [Ff][Rr][Oo][Mm] ;
AS         : [Aa][Ss] ;
RUN        : [Rr][Uu][Nn] ;
COPY       : [Cc][Oo][Pp][Yy] ;
ADD        : [Aa][Dd][Dd] ;
ENV        : [Ee][Nn][Vv] ;
ARG        : [Aa][Rr][Gg] ;
USER       : [Uu][Ss][Ee][Rr] ;
EXPOSE     : [Ee][Xx][Pp][Oo][Ss][Ee] ;
WORKDIR    : [Ww][Oo][Rr][Kk][Dd][Ii][Rr] ;
CMD        : [Cc][Mm][Dd] ;
ENTRYPOINT : [Ee][Nn][Tt][Rr][Yy][Pp][Oo][Ii][Nn][Tt] ;

FLAG       : '--' [a-zA-Z0-9_-]+ ('=' ~[ \t\r\n]+)? ;

EQUALS     : '=' ;
COLON      : ':' ;
LBRACK     : '[' ;
RBRACK     : ']' ;
COMMA      : ',' ;

STRING     : '"' ( '\\' . | ~["\\\r\n] )* '"'
           | '\'' ( '\\' . | ~['\\\r\n] )* '\''
           ;

ID         : [a-zA-Z_][a-zA-Z0-9_-]* ;

ARG_TOKEN  : ~[ \t\r\n=:"'[\],\\]+ ;

LINE_CONTINUATION
    : '\\' [ \t]* '\r'? '\n' -> skip
    ;

COMMENT
    : '#' ~[\r\n]* -> skip
    ;

NEWLINE
    : '\r'? '\n'
    ;

WS
    : [ \t]+ -> skip
    ;