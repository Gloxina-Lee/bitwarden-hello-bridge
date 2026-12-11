pub mod legacy_crypto;
pub mod native_messaging;
pub mod protocol;
pub mod sdk_ipc;

pub fn looks_like_user_id(value: &str) -> bool {
    value.len() == 36
        && value
            .chars()
            .enumerate()
            .all(|(index, character)| match index {
                8 | 13 | 18 | 23 => character == '-',
                _ => character.is_ascii_hexdigit(),
            })
}

#[cfg(test)]
mod tests {
    use super::looks_like_user_id;

    #[test]
    fn validates_user_ids_without_adding_a_uuid_dependency() {
        assert!(looks_like_user_id("12345678-1234-1234-1234-123456789abc"));
        assert!(!looks_like_user_id("12345678-1234-1234-1234-123456789abz"));
        assert!(!looks_like_user_id("too-short"));
    }
}
