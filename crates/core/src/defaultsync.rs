use std::collections::HashMap;

use crate::cpulimits::props_match;
use crate::defaults::DropInDefaults;
use crate::limits::Applier;

/// Reconciles desired unit defaults against currently observed unit properties, writing drop-ins
/// and applying live changes only when values drift.
pub fn reconcile_defaults(
    desired: &HashMap<String, HashMap<String, String>>,
    observed: &HashMap<String, HashMap<String, String>>,
    dropins: Option<&DropInDefaults>,
    applier: Option<&dyn Applier>,
) -> Vec<String> {
    let mut updated = Vec::new();
    for (unit, want) in desired {
        if want.is_empty() {
            continue;
        }
        let have = observed.get(unit);
        if let Some(h) = have
            && props_match(h, want)
        {
            continue;
        }
        if let Some(d) = dropins {
            let _ = d.write_unit(unit, want);
        }
        if let Some(a) = applier
            && a.apply(unit, want, true).is_ok()
        {
            updated.push(unit.clone());
        }
    }
    updated.sort();
    updated
}
