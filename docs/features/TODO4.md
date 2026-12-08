# Bug: scan falha silenciosamente quando Electrum retorna "missing transaction"

## Problema

O `full_scan` aborta completamente quando o Electrum server retorna `"missing transaction"` para qualquer tx do batch. Isso deixa o `wallet_utxos` com dados stale indefinidamente.

## Reprodução

1. Fazer uma transação sponsored (broadcast via LWK)
2. Imediatamente após, o scan tenta sincronizar
3. O Electrum server ainda não indexou a tx recém-broadcast
4. Electrum retorna `"missing transaction"` para essa tx
5. O `batch_transaction_get_raw` falha e o erro propaga com `?`
6. O scan inteiro aborta — `wallet_utxos` fica preso no estado anterior
7. Próximas chamadas a `wallet_utxos` retornam UTXOs já gastos como disponíveis

## Logs observados (lwk-sponsor)

```
[2026-12-08T15:43:58 WARN  electrum_client::raw_client] got error for req_id 1: Protocol(Object {"code": Number(-32603), "message": String("missing transaction")})
[2026-12-08T15:43:58 WARN  electrum_client::raw_client] removing all waiting req of this batch
```

## Impacto

- O backend aloca UTXOs já gastos para novos sponsors
- PSETs construídas com esses UTXOs falham com `bad-txns-inputs-missingorspent`
- O problema persiste até que o scan consiga rodar sem encontrar nenhuma tx faltando
- Quanto mais txs sponsored são feitas sem sync, mais UTXOs stale se acumulam

## Causa raiz

Arquivo: `lwk_wollet/src/clients/blocking/electrum_client.rs`, linha 132:

```rust
fn get_transactions(&self, txids: &[Txid]) -> Result<Vec<Transaction>, Error> {
    let txids: Vec<bitcoin::Txid> = txids
        .iter()
        .map(|t| bitcoin::Txid::from_raw_hash(t.to_raw_hash()))
        .collect();

    let mut result = vec![];
    for tx in self.client.batch_transaction_get_raw(&txids)? {  // <-- falha aqui
        let tx: Transaction = elements::encode::deserialize(&tx)?;
        result.push(tx);
    }
    Ok(result)
}
```

O `batch_transaction_get_raw` faz uma chamada batch ao Electrum. Se **qualquer tx** do batch não existir, o Electrum retorna erro, o `electrum_client` crate aborta o batch inteiro, e o `?` propaga o erro para cima.

A cadeia de chamada durante o scan:

```
full_scan_to_index()
  -> download_txs()          (mod.rs:287)
    -> get_transactions()    (electrum_client.rs:132)
      -> batch_transaction_get_raw()   // erro aqui mata tudo
```

## Correção

Tornar `get_transactions` tolerante a txs faltando quando o erro é de protocolo. O fallback busca individualmente, pulando (com log warn) as que realmente não existirem. Erros de conectividade (I/O, timeout) são propagados normalmente.

```rust
fn get_transactions(&self, txids: &[Txid]) -> Result<Vec<Transaction>, Error> {
    let txids: Vec<bitcoin::Txid> = txids
        .iter()
        .map(|t| bitcoin::Txid::from_raw_hash(t.to_raw_hash()))
        .collect();

    // Tenta batch primeiro (mais eficiente)
    match self.client.batch_transaction_get_raw(&txids) {
        Ok(raw_txs) => {
            let mut result = vec![];
            for tx in raw_txs {
                let tx: Transaction = elements::encode::deserialize(&tx)?;
                result.push(tx);
            }
            Ok(result)
        }
        // Erro de protocolo (ex: "missing transaction") → fallback individual
        Err(electrum_client::Error::Protocol(_)) => {
            log::warn!("batch_transaction_get_raw protocol error, falling back to individual fetches");
            let mut result = vec![];
            for txid in &txids {
                match self.client.transaction_get_raw(txid) {
                    Ok(raw_tx) => {
                        let tx: Transaction = elements::encode::deserialize(&raw_tx)?;
                        result.push(tx);
                    }
                    Err(e) => {
                        log::warn!(
                            "skipping missing transaction {}: {}",
                            txid, e
                        );
                    }
                }
            }
            if result.is_empty() && !txids.is_empty() {
                log::warn!(
                    "all {} transactions failed in individual fallback, scan will retry next cycle",
                    txids.len()
                );
            }
            Ok(result)
        }
        // Erro de conectividade (I/O, timeout) → propagar
        Err(e) => Err(e.into()),
    }
}
```

### Por que o fallback é seguro

- O `download_txs` (mod.rs:287) identifica cada tx pelo txid calculado a partir do conteúdo (`tx.txid()`), sem correspondência posicional com o vetor de txids pedidos. Pular txs faltando não corrompe a associação.
- Se nenhuma tx for baixada, `new_txs.txs.is_empty()` é true → `full_scan_to_index` retorna `Ok(None)` → nenhuma atualização é aplicada ao estado da wallet. Sem corrupção.
- O `electrum_client` crate (0.21) mantém a conexão TCP funcional após `Error::Protocol` — apenas descarta as respostas pendentes do batch. As chamadas individuais subsequentes funcionam normalmente.
- Txs faltando são retentadas automaticamente no próximo ciclo de scan.

### Distinção de erros

| Tipo de erro | Comportamento |
|---|---|
| `Error::Protocol` (ex: "missing transaction") | Fallback individual, pula txs faltando |
| `Error::IOError`, timeout, outros | Propaga o erro, scan falha explicitamente |

Razão: em erro de conectividade, as chamadas individuais também falhariam, gerando um scan silenciosamente vazio. Propagar o erro permite que o caller saiba que houve falha de rede.

## Notas

- A mesma lógica existe no `esplora.rs` mas o Esplora não é usado em produção (usamos Electrum).
- A tx faltando provavelmente é uma tx recém-broadcast que o Electrum ainda não indexou (race condition entre broadcast e indexação).
