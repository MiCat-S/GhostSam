package com.snothin.ghostsam.data.prefs

import com.snothin.ghostsam.R

/** KSU kernel-side variant (standalone route only): the chain re-delivers ksud every run; an
 *  already loaded variant is not replaced - switching needs a reboot. Effective value resolves
 *  at a single point (SettingsPrefs.effectiveKsudVariant). Key: ksud_variant. */
enum class KsudVariant(val labelResource: Int) {
    Default(R.string.settings_ksud_variant_default),
    Next(R.string.settings_ksud_variant_next),
    Baka(R.string.settings_ksud_variant_baka),
    MiCat(R.string.settings_ksud_variant_micat);

    val label: String
        get() = when (this) {
            Default -> "KernelSU"
            Next -> "KernelSU-Next"
            Baka -> "BakaSU"
            MiCat -> "KernelSU (MiCat-S)"
        }

    companion object {
        val defaultVariant = Baka

        fun parse(raw: String?): KsudVariant =
            entries.firstOrNull { it.name.equals(raw, ignoreCase = true) } ?: defaultVariant
    }
}
