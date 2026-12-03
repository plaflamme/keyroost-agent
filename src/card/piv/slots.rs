use keyroost_piv::Slot;

pub(crate) fn default_slots() -> Vec<Slot> {
    let mut slots = vec![
        Slot::Authentication,
        Slot::CardAuthentication,
        Slot::Signature,
    ];
    slots.extend(Slot::retired_all());
    slots
}

pub(crate) fn dedup_slots(slots: Vec<Slot>) -> Vec<Slot> {
    let mut deduped = Vec::with_capacity(slots.len());
    for slot in slots {
        if !deduped.contains(&slot) {
            deduped.push(slot);
        }
    }
    deduped
}

pub(crate) fn parse_slot(s: &str) -> Result<Slot, String> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err("PIV slot cannot be empty".to_owned());
    }

    let normalized = trimmed.to_ascii_lowercase();
    let hex = normalized.strip_prefix("0x").unwrap_or(&normalized);
    if hex.len() == 2
        && hex.bytes().all(|b| b.is_ascii_hexdigit())
        && let Ok(key_ref) = u8::from_str_radix(hex, 16)
    {
        return match key_ref {
            0x9A => Ok(Slot::Authentication),
            0x9C => Ok(Slot::Signature),
            0x9D => Ok(Slot::KeyManagement),
            0x9E => Ok(Slot::CardAuthentication),
            0x82..=0x95 => Ok(Slot::retired(key_ref - 0x81).expect("0x82..=0x95 maps to 1..=20")),
            _ => Err(format!(
                "invalid PIV slot '{s}': unknown hex slot ID 0x{key_ref:02x} (expected 9a, 9c, 9d, 9e, or 82-95)"
            )),
        };
    }

    match normalized.as_str() {
        "authentication" | "auth" => return Ok(Slot::Authentication),
        "signature" | "sig" => return Ok(Slot::Signature),
        "key-management" | "key_management" | "keymanagement" | "key-mgmt" | "keymgmt" | "km" => {
            return Ok(Slot::KeyManagement);
        }
        "card-authentication"
        | "card_authentication"
        | "cardauthentication"
        | "card-auth"
        | "card_auth"
        | "cardauth" => return Ok(Slot::CardAuthentication),
        _ => {}
    }

    if let Some(rest) = normalized
        .strip_prefix("retired-")
        .or_else(|| normalized.strip_prefix("retired_"))
        .or_else(|| normalized.strip_prefix("retired"))
        .or_else(|| normalized.strip_prefix('r'))
        && !rest.is_empty()
        && rest.bytes().all(|b| b.is_ascii_digit())
    {
        return rest
            .parse::<u8>()
            .ok()
            .and_then(Slot::retired)
            .ok_or_else(|| {
                format!("invalid PIV retired slot '{s}': expected retired1-retired20 (82-95)")
            });
    }

    Err(format!(
        "invalid PIV slot '{s}': expected a slot hex ID (9a, 9c, 9d, 9e, 82-95) or name (authentication, signature, key-management, card-authentication, retired1-retired20)"
    ))
}
