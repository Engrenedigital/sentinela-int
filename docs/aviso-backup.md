# Aviso de backup

O Sentinela não faz backup nem olha dentro dele. Ele lê um arquivo de estado que o **seu**
script de backup grava no servidor e avisa quando um item falta, falha, vem pequeno ou some.

## Como ligar

1. Faça o script de backup gravar `/var/lib/estado-backup/estado.json` (formato abaixo).
2. Reinstale o agente do servidor: a leitura existe a partir da versão 0.6.0.
3. Em **Editar servidor**, marque **Vigiar backup**. Sem a marca, nada é avisado.

A aba **Backup** dos detalhes do servidor mostra cada item. O tipo de aviso "Backup" liga e
desliga em Configurações, como os outros.

## Formato

```json
{
  "gerado_em": "2026-01-02T04:00:00Z",
  "itens": [
    {"nome": "bancos", "ultimo_ok": "2026-01-02T03:04:05Z", "validade_h": 26, "tamanho": 123456, "problema": ""},
    {"nome": "arquivos", "ultimo_ok": null, "validade_h": 26, "tamanho": 0, "problema": "falhou"}
  ]
}
```

| Campo | Regra |
|---|---|
| `gerado_em` | data RFC 3339 de quando o arquivo foi gravado |
| `itens` | até 32, com nomes sem repetir |
| `nome` | letras minúsculas, números, `.`, `_` e `-`; até 40 caracteres, começando por letra ou número |
| `ultimo_ok` | data da última cópia boa; `null` se nunca houve |
| `validade_h` | de 1 a 720: passadas essas horas desde `ultimo_ok`, o backup "faltou" |
| `tamanho` | em bytes |
| `problema` | `""`, `"falhou"` ou `"pequena"` |

O arquivo tem no máximo 64 KiB e precisa ser um arquivo comum (link simbólico é recusado).
Grave num temporário da mesma pasta e use `mv`, para o agente nunca ler um arquivo pela metade.

**Regrave o arquivo pelo menos a cada hora**, mesmo sem backup novo (um cron de 15 em 15
minutos resolve). Com `gerado_em` de mais de 1 hora o painel avisa "vigia parado": sem isso,
um cron morto pareceria um backup em dia.

## Quando avisa

- Uma vez quando o item passa a ter problema e uma vez quando volta; não repete a cada relatório.
- "Vigia parado" se o arquivo não existe, está ilegível ou velho, ou se o agente é antigo. Há
  5 minutos de carência depois que o servidor volta ou o agente é reinstalado.
- Servidor fora do ar não gera aviso de backup: o aviso de "fora do ar" já cobre.
