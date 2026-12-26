// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! `after-restore`: what a person decides after the server was restored from
//! a backup (`spec/protocol.md` §6.9, SCR-20).

use pr_client::{ReanchorBlock, ReanchorPreview, RestorePhase, TrustState};

use crate::args::Args;
use crate::cmd::{Ctx, R, api, client_err, ensure_unlocked, find_device, io_err, password};
use crate::cmd::{shown, tr, tr_arg, tr_num};
use crate::exec::block_on;
use crate::extra::utc_minutes;
use crate::term;

macro_rules! say {
    ($ctx:expr, $($t:tt)*) => {{
        let _ = writeln!($ctx.out, $($t)*);
    }};
}

const USAGE: &str =
    "usage: passreach after-restore [status] | confirm [--lost DEVICE]… [--yes] | bring-over";

/// `after-restore [status] | confirm | bring-over`
pub fn after_restore(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    match args.arg(0) {
        None | Some("status") => {
            args.allow(&[], &[])?;
            ensure_unlocked(ctx)?;
            status(ctx).map(drop)
        }
        Some("confirm") => confirm(ctx, args),
        Some("bring-over") => bring_over(ctx, args),
        Some(_) => Err(USAGE.to_owned()),
    }
}

/// Shows the phase, or that this device was left behind. `None` if there is
/// nothing to confirm.
fn status(ctx: &mut Ctx<'_>) -> R<Option<RestorePhase>> {
    let e = match block_on(ctx.client.sync().restore_phase()) {
        Ok(None) => {
            say!(
                ctx,
                "The server does not wait for any device: everything is as usual."
            );
            return Ok(None);
        }
        Ok(Some(p)) => {
            show(ctx, &p);
            return Ok(Some(p));
        }
        Err(e) => e,
    };
    match block_on(ctx.client.sync().reanchor_preview()) {
        Ok(p) if p.block == Some(ReanchorBlock::DeviceRemoved) => {
            say!(ctx, "{}. {}", tr("removed-title"), tr("removed-body"));
            Ok(None)
        }
        Ok(p) if alone(&p, &ctx.client.status().trust) => {
            if p.block.is_some() {
                say!(ctx, "{}. {}", tr("late-alone-title"), tr("late-alone-keys"));
            } else {
                say!(ctx, "{}. {}", tr("late-alone-title"), tr("late-alone-body"));
                say!(ctx, "  passreach after-restore bring-over");
            }
            Ok(None)
        }
        Ok(p) if p.needed => {
            say!(ctx, "{}", tr("late-body"));
            say!(ctx, "");
            match &p.block {
                Some(b) => say!(ctx, "{}", block_text(b)),
                None => {
                    say!(ctx, "{}", tr("late-help"));
                    say!(ctx, "  passreach after-restore bring-over");
                }
            }
            Ok(None)
        }
        _ => Err(client_err(&e)),
    }
}

/// The restored server does not know this device, and nobody went on without
/// it: it brings everything back itself, unless the keys were changed.
fn alone(p: &ReanchorPreview, trust: &TrustState) -> bool {
    p.needed
        && matches!(p.block, None | Some(ReanchorBlock::KeysDiffer))
        && !matches!(trust, TrustState::ServerUntrusted { .. })
}

fn show(ctx: &mut Ctx<'_>, p: &RestorePhase) {
    say!(ctx, "{}. {}", tr("restored-title"), tr("restored-intro"));
    say!(ctx, "");
    match p.backup_at {
        Some(t) => say!(
            ctx,
            "{}",
            tr_arg(
                "restored-backup-at",
                "date",
                &format!("{} UTC", utc_minutes(t))
            )
        ),
        None => say!(ctx, "{}", tr("restored-backup-unknown")),
    }
    say!(ctx, "{}:", tr("restored-devices"));
    for d in &p.devices {
        let id = d.device.id.to_string();
        let state = if d.missing {
            tr("restored-missing")
        } else {
            tr("restored-connected")
        };
        let this = if d.device.this_device {
            format!(" ({})", tr("restored-this-device"))
        } else {
            String::new()
        };
        say!(
            ctx,
            "  {}  {:<24} {state}{this}",
            id.get(..8).unwrap_or(&id),
            shown(&d.device.name)
        );
    }
    if crate::backend::live().is_some_and(|c| c.holds_back()) {
        say!(ctx, "");
        say!(ctx, "{}", tr("restored-keeps"));
    }
    say!(ctx, "");
    say!(ctx, "{}", tr("restored-ask"));
    say!(ctx, "{}", tr("restored-ask-body"));
    say!(ctx, "");
    say!(
        ctx,
        "{}:\n  passreach after-restore confirm [--lost DEVICE]",
        tr("restored-finish")
    );
}

fn confirm(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    args.allow(&["yes"], &["lost"])?;
    ensure_unlocked(ctx)?;
    let Some(p) = status(ctx)? else {
        return Ok(());
    };
    let all: Vec<_> = p.devices.iter().map(|d| d.device.clone()).collect();
    let mut lost = Vec::new();
    for q in args.all("lost") {
        lost.push(find_device(&all, q)?.id.clone());
    }
    let yes = args.flag("yes");
    for d in p.devices.iter().filter(|d| d.missing) {
        if lost.contains(&d.device.id) {
            continue;
        }
        let question = tr_arg("restored-lost", "name", &shown(&d.device.name));
        if yes || !term::confirm(&question, false).map_err(io_err)? {
            return Err(format!(
                "nothing was changed: \"{}\" is not complete yet. Unlock it once, and bring its \
                 changes over if it has fallen behind, or name it with --lost to go on without it",
                shown(&d.device.name)
            ));
        }
        lost.push(d.device.id.clone());
    }
    if !yes && !term::confirm(&format!("{}?", tr("restored-ask-check")), false).map_err(io_err)? {
        return Err("nothing was changed: unlock that device first".to_owned());
    }
    api(ctx.client.sync().finish_restore(p.head_seq, lost))?;
    say!(ctx, "{}", tr("restored-done"));
    if p.devices.iter().any(|d| d.missing) {
        // Not by name: one that is only incomplete is to stay.
        say!(ctx, "{}", tr("restored-remove-next"));
        say!(ctx, "  passreach devices revoke DEVICE");
    }
    Ok(())
}

fn bring_over(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    args.allow(&[], &[])?;
    ensure_unlocked(ctx)?;
    // What is wrong is known after a sync.
    let _ = block_on(ctx.client.sync().now());
    let p = api(ctx.client.sync().reanchor_preview())?;
    if !p.needed {
        say!(
            ctx,
            "Nothing to bring over: this device and the server know each other."
        );
        return Ok(());
    }
    let alone = alone(&p, &ctx.client.status().trust);
    match &p.block {
        Some(_) if alone => return Err(tr("late-alone-keys")),
        Some(b) => return Err(block_text(b)),
        None => {}
    }
    eprintln!(
        "{}",
        tr(if alone {
            "late-alone-password"
        } else {
            "late-password"
        })
    );
    let pw = password("Master password: ")?;
    let r = api(ctx.client.sync().reanchor(pw))?;
    let n = usize::try_from(r.carried_over).unwrap_or(usize::MAX);
    if alone {
        say!(ctx, "{}", tr("late-alone-done"));
    } else {
        say!(ctx, "{}", tr_num("late-done", "count", n));
    }
    if r.status.trust == TrustState::Restoring {
        say!(ctx, "{}", tr("diag-vault-restoring"));
    }
    if r.status.conflicts > 0 {
        say!(
            ctx,
            "Some items were changed on both sides: `passreach conflicts`."
        );
    }
    Ok(())
}

fn block_text(b: &ReanchorBlock) -> String {
    let list = |names: &[String]| {
        let names: Vec<String> = names.iter().map(|n| shown(n)).collect();
        names.join(", ")
    };
    match b {
        ReanchorBlock::KeysDiffer => tr("late-block-keys"),
        ReanchorBlock::DeviceRemoved => tr("removed-body"),
        ReanchorBlock::RemovedDevices { names } => {
            tr_arg("late-block-devices", "names", &list(names))
        }
        ReanchorBlock::WrittenByRemoved { names, let_in } => {
            let mut text = tr_arg("late-block-written", "names", &list(names));
            if !let_in.is_empty() {
                text.push(' ');
                text.push_str(&tr_arg("late-block-let-in", "names", &list(let_in)));
            }
            text
        }
    }
}
