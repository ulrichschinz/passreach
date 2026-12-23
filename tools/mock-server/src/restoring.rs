// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The restore phase of an account (protocol.md §6.9, SCR-18, ADR 0765).
//!
//! After a restore from a backup, the server may lack chain entries and
//! commits that devices hold. Until every active device has stated its heads
//! and the server holds all of them, the account takes only what brings lost
//! data back: a device that never saw it must not write first.

use std::collections::BTreeMap;

use super::{Account, Ctx, Device, Domain, Done, Event, done};
use crate::cbor::Value;
use crate::error::{ApiError, ApiResult};
use crate::parse::{Commit, Hash, Id, elem, field, fixed, uint};

/// A position in a chain or vault and the hash there.
type Head = (u64, Hash);

/// The heads one device has stated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Claim {
    pub(super) chain: Head,
    pub(super) vaults: BTreeMap<Id, Head>,
}

/// An account in the restore phase.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Restoring {
    /// When it began.
    pub(super) since: u64,
    /// By device.
    pub(super) claims: BTreeMap<Id, Claim>,
}

fn head(v: &Value) -> ApiResult<Head> {
    Ok((uint(elem(v, 0)?)?, fixed(elem(v, 1)?)?))
}

fn refused(detail: &str) -> ApiError {
    ApiError::new("Restoring", detail)
}

impl Account {
    /// Refuses a change that no restore re-upload makes.
    pub(super) fn refuse_while_restoring(&self) -> ApiResult<()> {
        if self.restoring.is_some() {
            return Err(refused("the account waits for its devices after a restore"));
        }
        Ok(())
    }

    /// Whether `device` may upload `c`: in the phase only what leads to the
    /// head it has stated for the vault.
    pub(super) fn may_upload(&self, device: &Id, c: &Commit) -> ApiResult<()> {
        let Some(r) = &self.restoring else {
            return Ok(());
        };
        let stated = r.claims.get(device).and_then(|k| k.vaults.get(&c.vault));
        match stated {
            Some((n, hash)) if c.counter < *n || (c.counter == *n && c.hash == *hash) => Ok(()),
            _ => Err(refused("only commits up to the head this device stated")),
        }
    }

    fn holds_entry(&self, (seq, hash): &Head) -> bool {
        usize::try_from(*seq)
            .ok()
            .and_then(|i| self.chain.get(i))
            .is_some_and(|e| e.hash == *hash)
    }
}

impl Domain {
    /// Whether the server holds the commit `head` of `vault`. One below the
    /// oldest kept commit counts: the server had it once.
    fn holds_commit(&self, vault: &Id, (counter, hash): &Head) -> bool {
        self.vaults.get(vault).is_some_and(|v| {
            *counter < v.base || v.commit(*counter).is_some_and(|c| c.hash == *hash)
        })
    }

    /// Puts every account into the restore phase; what devices stated in an
    /// earlier one no longer counts. Returns the number of accounts.
    pub fn begin_restoring(&mut self, now: u64) -> usize {
        for a in self.accounts.values_mut() {
            a.restoring = Some(Restoring {
                since: now,
                claims: BTreeMap::new(),
            });
        }
        self.accounts.len()
    }

    /// Ends the restore phase of an account without waiting for its devices
    /// (`passreach-admin accounts reopen`). `false`: it was not in one.
    pub fn end_restoring(&mut self, account: &Id, ctx: &Ctx) -> Result<bool, String> {
        let acc = self
            .accounts
            .get_mut(account)
            .ok_or_else(|| format!("no account {}", super::hex_id(account)))?;
        let was = acc.restoring.take().is_some();
        if was {
            self.record_audit(*account, None, "restore.reconciled", ctx);
        }
        Ok(was)
    }

    /// `POST /v1/account/reconcile`.
    pub fn reconcile(&mut self, header: Option<&str>, req: &Value, ctx: &Ctx) -> ApiResult<Done> {
        let (account, device) = self.device_caller(header, ctx)?;
        let internal = || ApiError::bare("Internal");
        let acc = self.accounts.get(&account).ok_or_else(internal)?;
        let answer = |restoring| Value::map([(1, Value::Bool(restoring))]);
        if acc.restoring.is_none() {
            return done(answer(false));
        }
        let chain = head(field(req, 1)?)?;
        if chain.0 <= acc.head().0 && !acc.holds_entry(&chain) {
            return Err(ApiError::new(
                "ChainConflict",
                "the server has another entry at this seq",
            ));
        }
        // Defensive: the schema admits only a map.
        let Value::Map(entries) = field(req, 2)? else {
            return Err(ApiError::bad("vault_heads must be a map"));
        };
        let mut vaults = BTreeMap::new();
        for (id, stated) in entries {
            let (id, stated) = (fixed::<16>(id)?, head(stated)?);
            if let Some(v) = self.vaults.get(&id) {
                if v.account != account {
                    return Err(ApiError::new("Forbidden", "vault of another account"));
                }
                if stated.0 <= v.head_pair().0 && !self.holds_commit(&id, &stated) {
                    return Err(ApiError::new(
                        "HeadMoved",
                        "the server has another commit at this counter",
                    ));
                }
            }
            vaults.insert(id, stated);
        }
        let acc = self.accounts.get_mut(&account).ok_or_else(internal)?;
        if let Some(r) = &mut acc.restoring {
            r.claims.insert(device, Claim { chain, vaults });
        }
        let events: Vec<Event> = self.settle(&account, ctx).into_iter().collect();
        Ok(Done {
            body: answer(events.is_empty()),
            events,
        })
    }

    /// Ends the restore phase once every active device has stated its heads
    /// and the server holds them all. The event wakes the waiting devices.
    pub(super) fn settle(&mut self, account: &Id, ctx: &Ctx) -> Option<Event> {
        let acc = self.accounts.get(account)?;
        let r = acc.restoring.as_ref()?;
        let held = |device: &Id| {
            r.claims.get(device).is_some_and(|k| {
                acc.holds_entry(&k.chain) && k.vaults.iter().all(|(id, h)| self.holds_commit(id, h))
            })
        };
        let mut active = acc.devices.iter().filter(|(_, d): &&(Id, Device)| d.active);
        if r.claims.is_empty() || !active.all(|(id, _)| held(id)) {
            return None;
        }
        let (seq, _) = acc.head();
        self.accounts.get_mut(account)?.restoring = None;
        self.record_audit(*account, None, "restore.reconciled", ctx);
        Some(Event::Chain {
            account: *account,
            seq,
        })
    }
}
