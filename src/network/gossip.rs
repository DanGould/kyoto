use std::collections::HashSet;

use bitcoin::{OutPoint, ScriptBuf, Transaction};
use tokio::sync::mpsc::Sender;

#[derive(Debug, Clone, Copy)]
pub(crate) enum TransactionCheck {
    NoMatch,
    SentToClient,
    Failed,
}

#[derive(Debug)]
pub(crate) struct GossipMonitor {
    scripts: HashSet<ScriptBuf>,
    txins: HashSet<OutPoint>,
    // Every transaction is forwarded, not only those paying or spending the watched set.
    everything: bool,
    sender: Sender<Transaction>,
}

impl GossipMonitor {
    pub(crate) fn new(
        scripts: HashSet<ScriptBuf>,
        txins: HashSet<OutPoint>,
        everything: bool,
        sender: Sender<Transaction>,
    ) -> Self {
        Self {
            scripts,
            txins,
            everything,
            sender,
        }
    }

    pub(crate) fn extend(
        &mut self,
        scripts: impl IntoIterator<Item = ScriptBuf>,
        txins: impl IntoIterator<Item = OutPoint>,
        everything: bool,
    ) {
        self.scripts.extend(scripts);
        self.txins.extend(txins);
        self.everything |= everything;
    }

    fn matches(&self, tx: &Transaction) -> bool {
        // All transactions check all outputs for constant time scanning
        let mut is_relevant = self.everything;
        for txin in &tx.input {
            is_relevant |= self.txins.contains(&txin.previous_output);
        }
        for txout in &tx.output {
            is_relevant |= self.scripts.contains(&txout.script_pubkey);
        }
        is_relevant
    }

    pub(crate) fn check_tx(&self, tx: Transaction) -> TransactionCheck {
        if self.matches(&tx) {
            let sent = self.sender.try_send(tx).is_ok();
            if sent {
                TransactionCheck::SentToClient
            } else {
                TransactionCheck::Failed
            }
        } else {
            TransactionCheck::NoMatch
        }
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::{absolute::LockTime, transaction::Version, Amount, ScriptBuf, TxOut};

    use super::*;

    fn payment(script: ScriptBuf) -> Transaction {
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![],
            output: vec![TxOut {
                value: Amount::from_sat(1),
                script_pubkey: script,
            }],
        }
    }

    #[test]
    fn a_monitor_for_everything_forwards_an_unwatched_transaction() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        let watched = ScriptBuf::from_bytes(vec![0x51]);
        let mut monitor =
            GossipMonitor::new(HashSet::from([watched.clone()]), HashSet::new(), false, tx);
        let unwatched = payment(ScriptBuf::from_bytes(vec![0x52]));
        assert!(matches!(
            monitor.check_tx(unwatched.clone()),
            TransactionCheck::NoMatch
        ));
        assert!(matches!(
            monitor.check_tx(payment(watched)),
            TransactionCheck::SentToClient
        ));
        monitor.extend([], [], true);
        assert!(matches!(
            monitor.check_tx(unwatched),
            TransactionCheck::SentToClient
        ));
        assert_eq!(rx.try_recv().unwrap().output.len(), 1);
        assert_eq!(
            rx.try_recv().unwrap().output[0].script_pubkey.as_bytes(),
            &[0x52]
        );
    }
}
