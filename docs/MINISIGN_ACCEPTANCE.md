# Aceitação real de assinaturas minisign

O pacote Ubuntu `minisign 0.12-1build1 amd64` foi descarregado de
`archive.ubuntu.com/ubuntu resolute/universe` e extraído para cache local,
sem instalação global. O SHA-256 do `.deb` foi verificado:

```
0184187b52dc59eb3f2c06d3b48006eef190d3582edddb4c9a2b1cff666b29a4
```

Executável local:

```
$HOME/.cache/sandboxlab/minisign/root/usr/bin/minisign
```

A aplicação aceita `SANDBOXLAB_MINISIGN=/caminho/para/minisign` e procura a
cache local apenas quando não existe no `PATH`. Um caminho explícito inválido
falha fechado.

A aceitação real gerou um par Ed25519 temporário com `minisign -G -W`, assinou
`SHA256SUMS` de uma imagem temporária, verificou a assinatura e confirmou a
rejeição de uma imagem adulterada e de `SHA256SUMS` alterado. O teste
repetível está em `tests/integration/test_minisign_real.py` e é ignorado
explicitamente quando o executável real não existe.

As chaves usadas no teste são temporárias e não são incluídas no repositório.
O teste não valida uma assinatura de uma imagem pública inexistente.
