// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! `passreach conflicts`: both values of everything two edits changed
//! differently, and the choice between them (ADR 0731).

use pr_client::{ConflictRef, ConflictView, FieldValue, ItemView, ListView, MatchMode, Resolution};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::args::Args;
use crate::cmd::{self, Ctx, R, api, ensure_unlocked, resolve};
use crate::exec::block_on;
use crate::extra::{item_summary_json, print_secret_json, utc_time};

macro_rules! say {
    ($ctx:expr, $($arg:tt)*) => {
        let _ = writeln!($ctx.out, $($arg)*);
    };
}

const USAGE: &str = "usage: passreach conflicts resolve <item> [--number N] --keep|--use-other";

fn plain(value: &str) -> FieldValue {
    FieldValue::Plain {
        value: value.to_owned(),
    }
}

const fn mode_name(m: MatchMode) -> &'static str {
    match m {
        MatchMode::Host => "host",
        MatchMode::Domain => "domain",
        MatchMode::Exact => "exact",
        MatchMode::Prefix => "prefix",
        MatchMode::Regex => "regex",
        MatchMode::Never => "never",
    }
}

/// The value the item has now for what `c` refers to; `None` if this
/// version cannot show it (a kind of data it does not know).
fn current(item: &ItemView, c: &ConflictView) -> Option<FieldValue> {
    let key = match &c.target {
        ConflictRef::Field { field_id } => {
            let f = item.fields.iter().find(|f| f.field_id == *field_id);
            return Some(f.map_or_else(|| plain("(deleted)"), |f| f.value.clone()));
        }
        ConflictRef::Key { key } => key.as_str(),
    };
    if let Some((what, id)) = key.strip_prefix("field-").and_then(|k| k.split_once(':')) {
        let f = item.fields.iter().find(|f| f.field_id.as_str() == id)?;
        return match what {
            "label" => Some(plain(&f.label)),
            "kind" => Some(plain(f.kind.name())),
            "sensitive" => Some(plain(&f.sensitive.to_string())),
            "section" => Some(plain(f.section.as_deref().unwrap_or_default())),
            _ => None,
        };
    }
    let s = &item.summary;
    Some(match key {
        "name" => plain(&s.name),
        "notes" => plain(&item.notes),
        "template" => plain(&s.template),
        "favorite" => plain(&s.favorite.to_string()),
        "reprompt" => plain(&s.reprompt.to_string()),
        "archived" => plain(&s.archived.to_string()),
        "uris" => {
            // The other value is "address (mode)": the same address now.
            let FieldValue::Plain { value } = &c.other else {
                return None;
            };
            let address = value.rsplit_once(" (").map_or(value.as_str(), |(a, _)| a);
            let now = item.uris.iter().find(|u| u.uri == address);
            now.map_or_else(
                || plain("(deleted)"),
                |u| plain(&format!("{} ({})", u.uri, mode_name(u.match_mode))),
            )
        }
        _ => return None,
    })
}

/// A value for the terminal; hidden ones only with `--show`.
fn shown(ctx: &Ctx<'_>, v: Option<&FieldValue>, show: bool) -> R<Option<Zeroizing<String>>> {
    Ok(match v {
        Some(FieldValue::Plain { value }) => Some(value.clone().into()),
        Some(FieldValue::Hidden { handle }) if show => {
            Some(cmd::reveal(ctx, handle)?.expose().to_owned().into())
        }
        Some(FieldValue::Hidden { .. } | FieldValue::Linked { .. }) | None => None,
    })
}

fn text(v: Option<&FieldValue>, value: Option<Zeroizing<String>>) -> Zeroizing<String> {
    let text = match (value, v) {
        (Some(s), _) if s.is_empty() => "(empty)".to_owned(),
        (Some(s), _) => s.replace('\n', "\n              "),
        (None, Some(FieldValue::Hidden { .. })) => "******** (--show)".to_owned(),
        (None, _) => "(cannot be shown)".to_owned(),
    };
    text.into()
}

/// `conflicts [--show] [--json]` and
/// `conflicts resolve <item> [--number N] --keep|--use-other`.
pub fn conflicts(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    if args.arg(0) == Some("resolve") {
        return choose(ctx, args);
    }
    args.allow(&["show"], &[])?;
    let show = args.flag("show");
    ensure_unlocked(ctx)?;
    let all = api(ctx.client.conflicts().list())?;
    let mut out = Vec::new();
    for c in &all {
        let item = api(ctx.client.vault().get(c.item.id.clone()))?;
        if !args.flag("json") {
            say!(ctx, "{}  {}", cmd::short_id(&c.item.id), c.item.name);
        }
        let mut entries = Vec::new();
        for (i, x) in c.conflicts.iter().enumerate() {
            let now = current(&item, x);
            let now_text = shown(ctx, now.as_ref(), show)?;
            let other = shown(ctx, Some(&x.other), show)?;
            if args.flag("json") {
                entries.push(json!({
                    "number": i + 1,
                    "label": x.label,
                    "current": now_text.as_deref(),
                    "other": other.as_deref(),
                    "device_name": x.device_name,
                    "time": x.time,
                }));
                continue;
            }
            let dev = x
                .device_name
                .as_deref()
                .map_or("another device".to_owned(), cmd::shown);
            say!(ctx, "  {:>2}. {}", i + 1, x.label);
            say!(ctx, "      now:    {}", *text(now.as_ref(), now_text));
            say!(ctx, "      other:  {}", *text(Some(&x.other), other));
            say!(ctx, "              from {dev}, {}", utc_time(x.time));
        }
        out.push(json!({ "item": item_summary_json(&c.item), "conflicts": entries }));
    }
    if args.flag("json") {
        print_secret_json(ctx, Value::Array(out));
    } else if all.is_empty() {
        say!(ctx, "No conflicts.");
    } else {
        say!(
            ctx,
            "Keep the values the items have now, or take the other ones:\n  \
             passreach conflicts resolve <item> [--number N] --keep|--use-other"
        );
    }
    Ok(())
}

fn choose(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    args.allow(&["keep", "use-other"], &["number"])?;
    let resolution = match (args.flag("keep"), args.flag("use-other")) {
        (true, false) => Resolution::KeepCurrent,
        (false, true) => Resolution::UseOther,
        _ => return Err(USAGE.to_owned()),
    };
    let number = match args.value("number").map(str::parse::<usize>) {
        None => None,
        Some(Ok(n)) if n > 0 => Some(n),
        Some(_) => return Err("usage: --number takes a number from `passreach conflicts`".into()),
    };
    let query = args
        .positional
        .get(2..)
        .filter(|r| !r.is_empty())
        .map(|r| r.join(" "))
        .ok_or(USAGE)?;
    ensure_unlocked(ctx)?;
    let id = resolve(ctx, &query, ListView::All)
        .or_else(|e| resolve(ctx, &query, ListView::Archive).map_err(|_| e))?;
    let all = api(ctx.client.conflicts().list())?;
    let entry = all
        .iter()
        .find(|c| c.item.id == id)
        .ok_or("this item has no conflicts (not found)")?;
    let chosen: Vec<&ConflictView> = match number {
        None => entry.conflicts.iter().collect(),
        Some(n) => vec![
            entry
                .conflicts
                .get(n - 1)
                .ok_or_else(|| format!("conflict {n} not found; see: passreach conflicts"))?,
        ],
    };
    // Taking one other value after the other would leave only the last one.
    if resolution == Resolution::UseOther
        && let Some(c) = chosen.iter().enumerate().find_map(|(i, c)| {
            chosen[..i]
                .iter()
                .any(|x| x.target == c.target)
                .then_some(c)
        })
    {
        return Err(format!(
            "\"{}\" has more than one other value; choose one with --number, see: passreach conflicts",
            c.label
        ));
    }
    let before = api(ctx.client.vault().get(id.clone()))?;
    for (n, c) in chosen.iter().enumerate() {
        // An item with "ask again" wants the master password (ADR 0714).
        let done = cmd::confirmed(ctx, || {
            let api = ctx.client.conflicts();
            block_on(api.resolve(id.clone(), c.id.clone(), resolution))
        });
        if let Err(e) = done {
            return Err(format!(
                "resolved {n} of {}; stopped at \"{}\": {e}",
                chosen.len(),
                c.label
            ));
        }
        // The item may have changed since the list was printed: say what
        // was replaced. A hidden value is not printed.
        if resolution == Resolution::UseOther
            && let Some(FieldValue::Plain { value }) = current(&before, c)
        {
            say!(
                ctx,
                "{}: replaced {}",
                c.label,
                *text(None, Some(value.into()))
            );
        }
    }
    let left = entry.conflicts.len() - chosen.len();
    say!(
        ctx,
        "Resolved {} conflict(s) of {}{}.",
        chosen.len(),
        entry.item.name,
        if left == 0 {
            String::new()
        } else {
            format!("; {left} left (numbered again)")
        }
    );
    Ok(())
}
