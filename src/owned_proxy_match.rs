pub(crate) type ManagedProxyFields = Vec<Option<Vec<u8>>>;

pub(crate) fn matches(
    current: &ManagedProxyFields,
    desired: &ManagedProxyFields,
    owned: &[ManagedProxyFields],
) -> bool {
    current == desired && owned.contains(desired)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_unchanged_fields_from_the_receipt_match() {
        let owned = vec![Some(vec![1]), Some(vec![2]), None];
        let foreign = vec![Some(vec![1]), Some(vec![3]), None];
        let receipt = [owned.clone()];
        assert!(matches(&owned, &owned, &receipt));
        assert!(!matches(&foreign, &owned, &receipt));
        assert!(!matches(&foreign, &foreign, &receipt));
        assert!(!matches(&owned, &owned, &[]));
    }
}
