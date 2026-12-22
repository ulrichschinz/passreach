// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Namespaces the sprint version of the real client does not offer yet:
//! every call fails with `Unsupported` (generated from `api.rs`).

#![allow(unused_variables, reason = "generated stubs ignore their arguments")]

use super::{RealClient, unsup};
use crate::api::*;
use crate::*;

impl Account for RealClient {
    fn unlock_methods(&self) -> ApiFuture<'_, UnlockMethods> {
        super::extras::unlock_methods(self)
    }
    fn set_pin(&self, pin: SecretString, proof: AccessProof) -> ApiFuture<'_, UnlockMethods> {
        unsup("Account::set_pin")
    }
    fn remove_pin(&self) -> ApiFuture<'_, UnlockMethods> {
        unsup("Account::remove_pin")
    }
    fn register_platform_key(
        &self,
        assertion: PlatformKeyAssertion,
        proof: AccessProof,
    ) -> ApiFuture<'_, UnlockMethods> {
        unsup("Account::register_platform_key")
    }
    fn remove_platform_key(&self) -> ApiFuture<'_, UnlockMethods> {
        unsup("Account::remove_platform_key")
    }
    fn confirm_access(&self, proof: AccessProof) -> ApiFuture<'_, ()> {
        unsup("Account::confirm_access")
    }
    fn change_password(&self, old: SecretString, new: SecretString) -> ApiFuture<'_, ()> {
        Box::pin(self.change_password_impl(old, new))
    }
    fn create_recovery_code(&self, proof: AccessProof) -> ApiFuture<'_, SecretString> {
        Box::pin(self.create_recovery_code_impl(proof))
    }
    fn remove_recovery_code(&self, proof: AccessProof) -> ApiFuture<'_, ()> {
        Box::pin(self.remove_recovery_code_impl(proof))
    }
    fn has_recovery_code(&self) -> ApiFuture<'_, bool> {
        super::extras::ready(self.has_recovery_code_now())
    }
    fn rotate_keys(&self, proof: AccessProof) -> ApiFuture<'_, RotationProgress> {
        Box::pin(self.rotate_impl(proof, Vec::new()))
    }
    fn rotation_state(&self) -> ApiFuture<'_, Option<RotationProgress>> {
        super::extras::ready(self.rotation_state_now())
    }
    fn emergency_kit(&self, proof: AccessProof) -> ApiFuture<'_, EmergencyKit> {
        Box::pin(self.emergency_kit_impl(proof))
    }
    fn confirm_rotation_kit(&self) -> ApiFuture<'_, RotationProgress> {
        Box::pin(self.confirm_rotation_kit_impl())
    }
    fn security_log(&self) -> ApiFuture<'_, Vec<SecurityEvent>> {
        Box::pin(self.security_log_impl())
    }
}

impl Autofill for RealClient {
    fn classify(&self, site: Site, item: ItemId) -> ApiFuture<'_, Classification> {
        super::extras::ready(self.autofill_classify(&site, &item))
    }
    fn candidates(&self, site: Site) -> ApiFuture<'_, Candidates> {
        super::extras::ready(self.autofill_candidates(&site))
    }
    fn fill_payload(&self, request: crate::FillRequest) -> ApiFuture<'_, FillPayload> {
        unsup("Autofill::fill_payload")
    }
    fn remember_site(&self, site: Site, item: ItemId) -> ApiFuture<'_, ItemView> {
        let r = self.autofill_remember_site(&site, &item);
        self.saved(r)
    }
}

impl PendingSaves for RealClient {
    fn offer(&self, login: CapturedLogin) -> ApiFuture<'_, Option<PendingSave>> {
        unsup("PendingSaves::offer")
    }
    fn list(&self) -> ApiFuture<'_, Vec<PendingSave>> {
        unsup("PendingSaves::list")
    }
    fn accept(&self, id: PendingSaveId) -> ApiFuture<'_, ItemView> {
        unsup("PendingSaves::accept")
    }
    fn dismiss(&self, id: PendingSaveId) -> ApiFuture<'_, ()> {
        unsup("PendingSaves::dismiss")
    }
    fn never_for_site(&self, id: PendingSaveId) -> ApiFuture<'_, ()> {
        unsup("PendingSaves::never_for_site")
    }
}

impl Passkeys for RealClient {
    fn list(&self, rp_id: &str, origin: Origin) -> ApiFuture<'_, Vec<PasskeyCandidate>> {
        let r = self.passkeys_list_impl(rp_id, &origin);
        Box::pin(async move { r })
    }
    fn create(
        &self,
        request: PasskeyCreateRequest,
        origin: Origin,
    ) -> ApiFuture<'_, PasskeyCreated> {
        Box::pin(self.passkeys_create_impl(request, origin))
    }
    fn get(&self, request: PasskeyGetRequest, origin: Origin) -> ApiFuture<'_, PasskeyAssertion> {
        Box::pin(self.passkeys_get_impl(request, origin))
    }
}

impl Totp for RealClient {
    fn code(&self, id: ItemId) -> ApiFuture<'_, TotpCode> {
        super::items::totp_code(self, &id)
    }
    fn parse_setup(&self, uri: SecretString) -> ApiFuture<'_, TotpSetup> {
        super::items::totp_setup(uri.expose())
    }
}

impl Devices for RealClient {
    fn list(&self) -> ApiFuture<'_, Vec<Device>> {
        Box::pin(self.devices_impl())
    }
    fn start_pairing(&self) -> ApiFuture<'_, PairingOffer> {
        Box::pin(self.start_pairing_impl())
    }
    fn pairing_status(&self, id: PairingId) -> ApiFuture<'_, PairingStatus> {
        Box::pin(self.pairing_status_impl(id))
    }
    fn confirm_pairing(
        &self,
        id: PairingId,
        matches: bool,
        proof: AccessProof,
    ) -> ApiFuture<'_, Device> {
        Box::pin(self.confirm_pairing_existing(id, matches, proof))
    }
    fn revoke(
        &self,
        id: DeviceId,
        was_unlocked: WasUnlocked,
        proof: AccessProof,
    ) -> ApiFuture<'_, RevokeOutcome> {
        Box::pin(self.revoke_impl(id, was_unlocked, proof))
    }
    fn rename_this_device(&self, name: &str) -> ApiFuture<'_, ()> {
        Box::pin(self.rename_this_device_impl(name.to_owned()))
    }
}

impl Sharing for RealClient {
    fn vaults(&self) -> ApiFuture<'_, Vec<VaultInfo>> {
        unsup("Sharing::vaults")
    }
    fn contacts(&self) -> ApiFuture<'_, Vec<Contact>> {
        unsup("Sharing::contacts")
    }
}

impl Transfer for RealClient {
    fn export(&self, request: ExportRequest) -> ApiFuture<'_, ExportFile> {
        unsup("Transfer::export")
    }
    fn detect(&self, content: SecretBytes) -> ApiFuture<'_, Vec<FormatGuess>> {
        unsup("Transfer::detect")
    }
    fn plan_import(&self, request: ImportRequest) -> ApiFuture<'_, ImportPlan> {
        unsup("Transfer::plan_import")
    }
    fn apply_import(
        &self,
        plan: ImportPlanId,
        choice: ImportChoice,
    ) -> ApiFuture<'_, ImportReport> {
        unsup("Transfer::apply_import")
    }
    fn discard_import(&self, plan: ImportPlanId) -> ApiFuture<'_, ()> {
        unsup("Transfer::discard_import")
    }
}

impl Generator for RealClient {
    fn password(&self, options: PasswordOptions) -> ApiFuture<'_, SecretString> {
        let r = super::extras::password(&options);
        if let Ok(v) = &r {
            self.remember_generated(v);
        }
        super::extras::ready(r)
    }
    fn passphrase(&self, options: PassphraseOptions) -> ApiFuture<'_, SecretString> {
        let r = super::extras::passphrase(&options);
        if let Ok(v) = &r {
            self.remember_generated(v);
        }
        super::extras::ready(r)
    }
    fn username(&self, options: UsernameOptions) -> ApiFuture<'_, String> {
        super::extras::ready(super::extras::username(options))
    }
    fn history(&self) -> ApiFuture<'_, Vec<GeneratedValue>> {
        super::extras::ready(self.generated_history())
    }
}

impl Diagnostics for RealClient {
    fn check_server(&self, url: &str) -> ApiFuture<'_, Vec<DiagResult>> {
        let url = url.to_owned();
        Box::pin(async move { self.diagnose(&url).await })
    }
}

impl Health for RealClient {
    fn report(&self) -> ApiFuture<'_, HealthReport> {
        Box::pin(async move { self.health_report() })
    }
}

impl Conflicts for RealClient {
    fn list(&self) -> ApiFuture<'_, Vec<ItemConflicts>> {
        unsup("Conflicts::list")
    }
    fn resolve(
        &self,
        item: ItemId,
        conflict: ConflictId,
        resolution: Resolution,
    ) -> ApiFuture<'_, ItemView> {
        unsup("Conflicts::resolve")
    }
}

impl Templates for RealClient {
    fn list(&self) -> ApiFuture<'_, Vec<Template>> {
        super::extras::ready(Ok(super::extras::templates()))
    }
}

impl SettingsApi for RealClient {
    fn get(&self) -> ApiFuture<'_, Settings> {
        super::extras::ready(Ok(self.settings_get()))
    }
    fn set(&self, settings: Settings) -> ApiFuture<'_, Settings> {
        super::extras::ready(Ok(self.settings_set(settings)))
    }
}
