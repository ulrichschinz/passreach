<!--
SPDX-FileCopyrightText: PassReach contributors
SPDX-License-Identifier: MPL-2.0
-->

# User texts the client API still needs from I-01

`ClientError::message()` and `Confirmation::message` return `None` for the
cases below because the I-01 catalogue (`i18n/*/*.ftl`) has no text yet
(ADR 0573). The UI shows its generic error until then. This list is kept up
to date by F-04 and later client packages; the catalogue itself is changed
only by I-01. Proposals follow the I-01 style (no exclamation marks, terms
from `i18n/terms.toml`); I-01 may reword them.

## Errors

| Case | Proposed id | Variables | en | de |
|---|---|---|---|---|
| `NoAccount` | `err-no-account` | – | This device is not set up yet. | Dieses Gerät ist noch nicht eingerichtet. |
| `AccountExists` | `err-account-exists` | – | This device already belongs to a vault. | Dieses Gerät gehört schon zu einem Tresor. |
| `PlatformKeyUnavailable` | `lock-passkey-off` | – | Passkey unlock is not set up on this device. Unlock with your master password. | Entsperren mit Passkey ist auf diesem Gerät nicht eingerichtet. Entsperre mit deinem Master-Passwort. |
| `RepromptRequired` | `item-confirm-again` | – | Confirm it is you before this item is shown or filled. | Bestätige, dass du es bist, bevor dieser Eintrag gezeigt oder gefüllt wird. |
| `NotFound` | `err-not-found` | – | This no longer exists. It may have been deleted on another device. | Das gibt es nicht mehr. Vielleicht wurde es auf einem anderen Gerät gelöscht. |
| `TooLarge` | `err-too-large` | `$limit` (MiB, number) | This is too large. The limit is { $limit } MiB. | Das ist zu groß. Die Grenze liegt bei { $limit } MiB. |
| `KdfTooWeak` | `conn-kdf-weak-body` | – | The server offers protection for your password that is weaker than this device accepts. Nothing was sent. Tell the person who runs the server. | Der Server bietet für dein Passwort einen schwächeren Schutz an, als dieses Gerät annimmt. Es wurde nichts gesendet. Sag der Person Bescheid, die den Server betreibt. |
| `InviteUsed` | `setup-server-link-used` | – | This invitation link was already used. Ask for a new one. | Dieser Einladungslink wurde schon benutzt. Bitte um einen neuen. |
| `PairingExpired` | `pair-expired` | – | The 10 minutes for adding this device are over. Start again on the other device. | Die 10 Minuten zum Hinzufügen sind vorbei. Beginne auf dem anderen Gerät neu. |
| `PairingAlreadyAnswered` (`AlreadySet`) | `pair-taken` | – | Another device already answered this link. Start again on the other device. | Ein anderes Gerät hat auf diesen Link schon geantwortet. Beginne auf dem anderen Gerät neu. |
| `WrongPin` | `lock-pin-wrong` | `$remaining` (number) | That PIN does not match. { $remaining -> [one] One more try, then PIN unlock switches off. *[other] { $remaining } tries left. } | Diese PIN passt nicht. { $remaining -> [one] Noch ein Versuch, dann wird das Entsperren mit PIN abgeschaltet. *[other] Noch { $remaining } Versuche. } |
| `WrongFilePassword` | `import-wrong-password` | – | This password does not open the file. | Dieses Passwort öffnet die Datei nicht. |
| `BadCredentials` | `lock-kit-wrong` | – | The server does not accept this emergency kit, recovery code or password. Check them and try again later. | Der Server nimmt dieses Notfallkit, diesen Wiederherstellungscode oder dieses Passwort nicht an. Prüfe die Angaben und versuche es später noch einmal. |
| `QuotaExceeded` | `conn-quota-body` | – | Your vault on the server is full. Delete attachments or items you no longer need. | Dein Tresor auf dem Server ist voll. Lösche Anhänge oder Einträge, die du nicht mehr brauchst. |
| `AttachmentDamaged` | `item-attachment-damaged` | – | This attachment is damaged and cannot be opened. It was damaged on the server or while it was uploaded. | Dieser Anhang ist beschädigt und lässt sich nicht öffnen. Er wurde auf dem Server oder beim Hochladen beschädigt. |
| `WrongPassword` at kit login (a wrong password and a kit from before a key change look the same) | `lock-kit-password-wrong` | – | The master password does not match, or this emergency kit is older than the last key change. Only the newest kit works. | Das Master-Passwort passt nicht, oder dieses Notfallkit ist älter als der letzte Schlüsselwechsel. Nur das neueste Kit funktioniert. |
| `GrantRejected` | `conn-grant-rejected-body` | – | New keys from another device could not be checked and were not used. This device keeps working with the previous keys. | Neue Schlüssel von einem anderen Gerät ließen sich nicht prüfen und wurden nicht übernommen. Dieses Gerät arbeitet mit den bisherigen Schlüsseln weiter. |

## Server not trusted, by sub-code (SCR-03)

Until these exist, `SnapshotUnexpected` and `CommitRevision` show
`conn-rollback-body`, and `ChainGap` and `CommitGap` the generic
`status-untrusted`.

| Case | Proposed id | Variables | en | de |
|---|---|---|---|---|
| `ChainGap`, `CommitGap` (an empty page below the head the server reports) | `conn-withheld-body` | – | The server says there are newer changes but does not send them. { -brand-name } does not take anything over, and your items on this device stay as they are. Tell the person who runs the server. | Der Server meldet neuere Änderungen, schickt sie aber nicht. { -brand-name } übernimmt nichts, und deine Einträge auf diesem Gerät bleiben, wie sie sind. Sag der Person Bescheid, die den Server betreibt. |
| `SnapshotUnexpected` (the server claims to have dropped history it must still keep) | `conn-snapshot-unexpected-body` | – | The server says it no longer has changes that it must still keep. This device does not accept that for now and keeps working with what it has. If the server was really reset, syncing resumes on its own later. Tell the person who runs the server. | Der Server sagt, er habe Änderungen nicht mehr, die er noch aufbewahren muss. Dieses Gerät nimmt das vorerst nicht an und arbeitet mit dem weiter, was es hat. Wenn der Server wirklich zurückgesetzt wurde, geht der Abgleich später von selbst weiter. Sag der Person Bescheid, die den Server betreibt. |

`WrongPin` uses `lock-wrong` (no count) until `lock-pin-wrong` exists.
`RateLimited` uses `lock-wait` and `UnknownDevice` uses `diag-login-revoked`
until I-01 decides whether they need own texts. `InvalidInput`,
`InvalidState`, `Unsupported` and `Internal` are programming errors and keep
the generic text.

## Fill confirmations

| Case | Proposed id | Variables | en | de |
|---|---|---|---|---|
| `CrossSiteFormAction` (SCR-02 rule 5) | `popup-form-target-confirm` | `$pageHost`, `$targetHost` | The form on { $pageHost } sends what you enter to { $targetHost }. Fill it anyway? | Das Formular auf { $pageHost } sendet deine Eingaben an { $targetHost }. Trotzdem füllen? |
| `InsecureScheme` (page, frame or form target on plain http) | `popup-insecure-confirm` | `$saved`, `$current` | { $current } is not protected by encryption. Others on the network can read what is filled in. Saved for { $saved }. Fill it anyway? | { $current } ist nicht verschlüsselt. Andere im Netz können mitlesen, was gefüllt wird. Gespeichert für { $saved }. Trotzdem füllen? |
| `Unrelated` (`08` §6: a warning, stronger than the related-site question; `Related` keeps `popup-wrong-site-detail`) | `popup-unrelated-confirm` | `$saved`, `$current` | This item was saved for { $saved }. { $current } is a different site. If a site you do not trust asks for this login, do not fill it. Fill it anyway? | Dieser Eintrag wurde für { $saved } gespeichert. { $current } ist eine andere Website. Wenn eine Website, der du nicht vertraust, nach diesen Zugangsdaten fragt, fülle sie nicht aus. Trotzdem füllen? |
| `PaymentData` (card number, security code, expiry or IBAN on a page that is not a hit) | `popup-payment-confirm` | `$current` | Fill card details into { $current }? This card is not saved for this page. | Kartendaten in { $current } füllen? Diese Karte ist nicht für diese Seite gespeichert. |
| `Related`/`Unrelated` for an item without address (`saved` is `None`) | `popup-no-address-detail` | `$current` | This item has no address. This page is { $current }. | Dieser Eintrag hat keine Adresse. Diese Seite ist { $current }. |
| `InsecureScheme` for an item without address | `popup-insecure-no-address-confirm` | `$current` | { $current } is not protected by encryption. Fill it anyway? | { $current } ist nicht verschlüsselt. Trotzdem füllen? |

## Pairing on the existing device

| Case | Proposed id | Variables | en | de |
|---|---|---|---|---|
| `PairingReady` / `PairingStatus.peer` | `pair-peer-intro` | `$name` | { $name } wants to join. Compare the safety number on both devices. | { $name } möchte hinzukommen. Vergleiche die Sicherheitsnummer auf beiden Geräten. |
| `PairingRejected` (the new device said no after this one confirmed and sent the keys). **Goes with ADR 0124 (SCR-08):** the hand-over now waits for the new device's decision, so this case cannot occur; I-01 drops the text when C-07 drops the path | `pair-rejected-late` | `$name` | { $name } did not confirm the safety number, but this device had already sent it the keys. Remove { $name } and change the keys, so that whoever answered cannot use them. | { $name } hat die Sicherheitsnummer nicht bestätigt, aber dieses Gerät hatte die Schlüssel schon geschickt. Entferne { $name } und wechsle die Schlüssel, damit niemand sie nutzen kann, der geantwortet hat. |

## Key rotation

The new kit after a rotation (`Account::emergency_kit`,
`Account::confirm_rotation_kit`, `spec/protocol.md` §8.1).

| Case | Proposed id | Variables | en | de |
|---|---|---|---|---|
| New kit shown after a rotation | `rotate-kit-new` | – | Your keys have changed, so you need a new emergency kit. Print or save it now. Then destroy the old kit and the old recovery code: they no longer open your vault. | Deine Schlüssel wurden gewechselt, deshalb brauchst du ein neues Notfallkit. Drucke oder speichere es jetzt. Vernichte danach das alte Kit und den alten Wiederherstellungscode: Sie öffnen deinen Tresor nicht mehr. |
| `rotation_state()` is open at unlock | `rotate-kit-reminder` | – | The key change is not finished: confirm that you printed or saved the new emergency kit. | Der Schlüsselwechsel ist noch nicht abgeschlossen: Bestätige, dass du das neue Notfallkit gedruckt oder gespeichert hast. |

## Status line and items

| Case | Proposed id | Variables | en | de |
|---|---|---|---|---|
| `TrustState::Restoring` | `status-restoring` | – | The server is being restored. This device keeps working; changes are sent later. | Der Server wird wiederhergestellt. Dieses Gerät arbeitet weiter; Änderungen werden später gesendet. |
| `TrustState::GrantRejected` | `status-grant-rejected` | – | New keys from another device were not accepted. This device keeps the previous keys. | Neue Schlüssel von einem anderen Gerät wurden nicht übernommen. Dieses Gerät behält die bisherigen Schlüssel. |
| `ItemSummary.damaged_by` (item state `Damaged`) | `item-damaged-by` | `$device` | Damaged (by { $device }). The last readable version is shown. | Beschädigt (von { $device }). Gezeigt wird die letzte lesbare Fassung. |

The existing `pair-safety-number-intro` says "The digits must be exactly the
same", but the safety number is six words (`spec/protocol.md` §9.1 step 3);
I-01 should adjust it.
