//! Domain models for the registry: users/roles, projects, and credits.
//!
//! The role separation here is itself a fraud-prevention control, not just
//! an access-control nicety: a Developer can never verify their own
//! project's credits, so no single actor can both mint and approve supply.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum Role {
    /// Submits projects and requests credit issuance. Cannot self-verify.
    Developer,
    /// Independently reviews and approves/rejects issuance requests.
    Verifier,
    /// Registry oversight: can view everything, flag anomalies, freeze credits.
    Admin,
    /// Purchases and retires credits. Retirement is permanent.
    Buyer,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    pub id: String,
    pub name: String,
    pub role: Role,
}

impl User {
    pub fn new(name: &str, role: Role) -> Self {
        User {
            id: format!("user-{}", &Uuid::new_v4().to_string()[..8]),
            name: name.to_string(),
            role,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum ProjectStatus {
    PendingVerification,
    Approved,
    Rejected,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Project {
    pub id: String,
    pub developer_id: String,
    pub name: String,
    pub location: String,
    /// e.g. "Afforestation", "Cookstove Distribution", "Solar Mini-grid"
    pub methodology: String,
    pub vintage_year: u16,
    /// Rough project bounding box or point, used later for the anomaly
    /// checker to flag geographically overlapping "different" projects.
    pub geo_coordinates: (f64, f64),
    pub status: ProjectStatus,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum CreditStatus {
    Issued,
    Held,
    Retired,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Credit {
    /// Globally unique serial number - this is what makes double-counting
    /// structurally impossible: the same serial can never be issued twice,
    /// and once retired, its status can never move backward.
    pub serial_number: String,
    pub project_id: String,
    pub verifier_id: String,
    pub owner_id: String,
    pub status: CreditStatus,
    pub vintage_year: u16,
}

/// Central place for "who can do what" - keeping this as one function
/// rather than scattering checks makes the access-control model auditable
/// at a glance, which matters for a registry whose whole value proposition
/// is trustworthiness.
pub fn can_verify_project(verifier: &User, project: &Project) -> Result<(), String> {
    if verifier.role != Role::Verifier {
        return Err(format!("{} is not a Verifier and cannot approve issuance", verifier.name));
    }
    if verifier.id == project.developer_id {
        return Err("a verifier cannot approve a project they developed themselves".to_string());
    }
    Ok(())
}

pub fn can_retire_credit(buyer: &User, credit: &Credit) -> Result<(), String> {
    if buyer.role != Role::Buyer && buyer.role != Role::Admin {
        return Err(format!("{} does not hold buyer/admin rights to retire credits", buyer.name));
    }
    if credit.status == CreditStatus::Retired {
        return Err(format!("credit {} is already retired and cannot be retired again", credit.serial_number));
    }
    if credit.owner_id != buyer.id {
        return Err(format!("{} does not own credit {}", buyer.name, credit.serial_number));
    }
    Ok(())
}
