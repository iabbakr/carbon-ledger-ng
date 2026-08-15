//! Rule-based anomaly flagging.
//!
//! This deliberately does NOT auto-block anything - real MRV practice is to
//! flag suspicious patterns for human review, not to silently reject them.
//! An automated hard block on a false positive can bury a legitimate
//! developer's project indefinitely with no recourse.

use crate::models::Project;

const OVERLAP_THRESHOLD_DEGREES: f64 = 0.01; // roughly ~1km at the equator

#[derive(Debug, Clone)]
pub struct AnomalyFlag {
    pub rule: String,
    pub detail: String,
}

/// Flag pairs of *different* projects whose claimed coordinates are
/// suspiciously close together - a common pattern in carbon fraud where the
/// same land area is used to back multiple credit issuances.
pub fn check_geo_overlap(new_project: &Project, existing: &[Project]) -> Vec<AnomalyFlag> {
    let mut flags = Vec::new();
    for other in existing {
        if other.id == new_project.id {
            continue;
        }
        let (lat1, lon1) = new_project.geo_coordinates;
        let (lat2, lon2) = other.geo_coordinates;
        let distance_approx = ((lat1 - lat2).powi(2) + (lon1 - lon2).powi(2)).sqrt();

        if distance_approx < OVERLAP_THRESHOLD_DEGREES {
            flags.push(AnomalyFlag {
                rule: "GEO_OVERLAP".to_string(),
                detail: format!(
                    "project '{}' claims coordinates within ~1km of existing project '{}' ({})",
                    new_project.name, other.name, other.id
                ),
            });
        }
    }
    flags
}

/// Flag a verifier who approves an unusually high share of one developer's
/// projects - a proxy for collusion between a developer and a "friendly"
/// verifier.
pub fn check_verifier_concentration(
    verifier_id: &str,
    developer_id: &str,
    approvals_by_this_verifier_for_this_developer: usize,
    total_approvals_by_this_verifier: usize,
) -> Option<AnomalyFlag> {
    if total_approvals_by_this_verifier < 4 {
        return None; // not enough history to judge
    }
    let share = approvals_by_this_verifier_for_this_developer as f64
        / total_approvals_by_this_verifier as f64;

    if share > 0.7 {
        Some(AnomalyFlag {
            rule: "VERIFIER_CONCENTRATION".to_string(),
            detail: format!(
                "verifier {} has approved {:.0}% of their total approvals for a single developer {}",
                verifier_id, share * 100.0, developer_id
            ),
        })
    } else {
        None
    }
}
