// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Contract tests of the PassReach HTTP API v1 (`spec/api.md`), run against
//! the in-process mock or `PASSREACH_CONTRACT_URL` (ADR 0506).

#![forbid(unsafe_code)]

#[cfg(test)]
mod fixtures;
#[cfg(test)]
mod harness;
#[cfg(test)]
mod sample;

#[cfg(test)]
mod account;
#[cfg(test)]
mod accounts;
#[cfg(test)]
mod auth;
#[cfg(test)]
mod authors;
#[cfg(test)]
mod blobs;
#[cfg(test)]
mod boundaries;
#[cfg(test)]
mod control;
#[cfg(test)]
mod events;
#[cfg(test)]
mod faults;
#[cfg(test)]
mod host;
#[cfg(test)]
mod pairing;
#[cfg(test)]
mod ratelimits;
#[cfg(test)]
mod rekey_restore;
mod restoring;
#[cfg(test)]
mod server;
#[cfg(test)]
mod single_checks;
#[cfg(test)]
mod spec_errors;
#[cfg(test)]
mod vaults;
#[cfg(test)]
mod vectors;
