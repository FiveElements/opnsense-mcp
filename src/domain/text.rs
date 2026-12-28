//! Texte montré à l'humain qui confirme (questions d'élicitation, MRTR, tâches) : les valeurs viennent de l'agent ou
//! d'OPNsense et ne doivent ni casser la ligne ni tromper le lecteur.
//!
//! Sont retirés : caractères de contrôle (remplacés par une espace), caractères de format Unicode invisibles
//! (catégorie Cf : contrôles bidirectionnels U+202A–U+202E et U+2066–U+2069, espaces de largeur nulle, BOM, tirets
//! conditionnels, étiquettes U+E0000–U+E007F), sélecteurs de variante, et séparateurs de ligne ou de paragraphe
//! (U+2028, U+2029, remplacés par une espace). Une valeur tronquée l'annonce avec sa longueur réelle.
//!
//! Les réponses à l'agent perdent aussi ces caractères invisibles ([`strip_invisible`]) : journaux, noms DHCP et requêtes
//! DNS viennent de tiers, qui pourraient y cacher un texte que l'humain ne voit pas.
use serde_json::Value;

/// Caractère invisible ou qui réordonne l'affichage (retiré du texte montré à l'humain).
pub fn is_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'
            | '\u{1160}'
            | '\u{17B4}'
            | '\u{17B5}'
            | '\u{180B}'..='\u{180F}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF0}'..='\u{FFFB}'
            | '\u{110BD}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0000}'..='\u{E0FFF}'
    )
}

/// Neutralise `s` pour l'affichage à l'humain : contrôles et séparateurs de ligne remplacés par une espace,
/// caractères invisibles ou bidirectionnels retirés, au plus `max` caractères (`usize::MAX` : sans limite) ; une
/// troncature est signalée avec la longueur réelle.
pub fn for_human(s: &str, max: usize) -> String {
    let clean: String = s
        .chars()
        .filter(|c| !is_invisible(*c))
        .map(|c| if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}' | '\u{0085}') { ' ' } else { c })
        .collect();
    let len = clean.chars().count();
    if len <= max {
        return clean;
    }
    let mut out: String = clean.chars().take(max).collect();
    out.push_str(&format!("… ({len} caractères)"));
    out
}

/// Retire les caractères invisibles ([`is_invisible`]) de chaque texte d'une réponse, clés comprises ; les retours à la
/// ligne et le reste du texte sont gardés.
pub fn strip_invisible(v: Value) -> Value {
    let clean = |s: String| if s.contains(is_invisible) { s.replace(is_invisible, "") } else { s };
    match v {
        Value::String(s) => Value::String(clean(s)),
        Value::Array(a) => Value::Array(a.into_iter().map(strip_invisible).collect()),
        Value::Object(o) => Value::Object(o.into_iter().map(|(k, i)| (clean(k), strip_invisible(i))).collect()),
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn responses_lose_invisible_characters_only() {
        let v = serde_json::json!({"no\u{200B}m": ["a\u{E0041}\u{202E}b\nsuite", 1, null], "é": "日本 ✓"});
        assert_eq!(strip_invisible(v), serde_json::json!({"nom": ["ab\nsuite", 1, null], "é": "日本 ✓"}));
    }

    #[test]
    fn strips_bidi_and_zero_width_characters() {
        // U+202E (RLO) inverse l'affichage : « rule-gpj.exe » se lirait « rule-exe.jpg »
        assert_eq!(for_human("ok\u{202E}gpj.exe", 80), "okgpj.exe");
        assert_eq!(for_human("sans\u{200B}impact\u{2066}x\u{2069}\u{FEFF}", 80), "sansimpactx");
        assert_eq!(for_human("a\u{E0041}b\u{00AD}c", 80), "abc");
        assert_eq!(for_human("ligne\u{2028}suite\npuis\tfin", 80), "ligne suite puis fin");
        // texte ordinaire (accents, CJK, emoji) intact
        assert_eq!(for_human("règle « LAN » 日本 ✓", 80), "règle « LAN » 日本 ✓");
    }

    #[test]
    fn truncation_announces_the_real_length() {
        assert_eq!(for_human(&"x".repeat(100), 10), format!("{}… (100 caractères)", "x".repeat(10)));
        assert_eq!(for_human(&"y".repeat(100), usize::MAX), "y".repeat(100));
    }
}
