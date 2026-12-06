import type { IconName } from "../ui/Icon.vue";
import { t } from "./i18n";

/**
 * The web's secret types (murmurvault `resources/js/vault/secretTypes.ts`).
 * Labels are read at render time ("KV" is untranslated by design).
 */
export const SECRET_TYPES: Record<string, { label: () => string; icon: IconName }> = {
  api_key: { label: () => "KV", icon: "key" },
  login: { label: () => t("Login"), icon: "user" },
  recovery_codes: { label: () => t("Recovery Codes"), icon: "list-checks" },
  secure_note: { label: () => t("Secure Note"), icon: "note" },
};

export const typeOf = (type: string) => SECRET_TYPES[type] ?? { label: () => type, icon: "note" as IconName };
