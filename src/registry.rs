//! Ties the ledger, domain models, and anomaly checks together into a single
//! in-memory registry. In production this would sit in front of Postgres
//! (see README) - the point of this module is to prove the workflow and
//! integrity guarantees independent of any storage backend.

use serde_json::json;

use crate::anomaly::{check_geo_overlap, AnomalyFlag};
use crate::ledger::{EventType, LedgerEntry, GENESIS_HASH};
use crate::models::{can_retire_credit, can_verify_project, Credit, CreditStatus, Project, ProjectStatus, User};

pub struct Registry {
    pub projects: Vec<Project>,
    pub credits: Vec<Credit>,
    pub ledger: Vec<LedgerEntry>,
    pub flags: Vec<AnomalyFlag>,
    next_credit_seq: u64,
}

impl Registry {
    pub fn new() -> Self {
        Registry {
            projects: Vec::new(),
            credits: Vec::new(),
            ledger: Vec::new(),
            flags: Vec::new(),
            next_credit_seq: 1,
        }
    }

    fn append(&mut self, event_type: EventType, data: serde_json::Value, actor_id: &str) {
        let prev_hash = self
            .ledger
            .last()
            .map(|e| e.entry_hash.clone())
            .unwrap_or_else(|| GENESIS_HASH.to_string());
        let index = self.ledger.len() as i64;
        let entry = LedgerEntry::new(index, event_type, data, actor_id, &prev_hash);
        self.ledger.push(entry);
    }

    /// Register a project. Runs the geo-overlap anomaly check against all
    /// existing projects and records any flags, but does not block
    /// registration - flags are surfaced for a human (Admin) to review.
    pub fn register_project(&mut self, developer: &User, project: Project) -> Result<(), String> {
        if project.developer_id != developer.id {
            return Err("project.developer_id must match the submitting developer".to_string());
        }

        let flags = check_geo_overlap(&project, &self.projects);
        for flag in &flags {
            self.append(
                EventType::AnomalyFlagged,
                json!({"rule": flag.rule, "detail": flag.detail, "project_id": project.id}),
                "system",
            );
        }
        self.flags.extend(flags);

        self.append(
            EventType::ProjectRegistered,
            json!({
                "project_id": project.id,
                "developer_id": project.developer_id,
                "name": project.name,
                "methodology": project.methodology,
                "vintage_year": project.vintage_year,
            }),
            &developer.id,
        );
        self.projects.push(project);
        Ok(())
    }

    /// A verifier approves a project and mints a credit against it. Enforces
    /// that the verifier is not the project's own developer (RBAC + fraud
    /// control combined).
    pub fn issue_credit(&mut self, verifier: &User, project_id: &str) -> Result<Credit, String> {
        let project = self
            .projects
            .iter_mut()
            .find(|p| p.id == project_id)
            .ok_or_else(|| format!("no project with id {}", project_id))?;

        can_verify_project(verifier, project)?;

        project.status = ProjectStatus::Approved;

        let serial_number = format!("CR-NG-{:06}", self.next_credit_seq);
        self.next_credit_seq += 1;

        let credit = Credit {
            serial_number: serial_number.clone(),
            project_id: project.id.clone(),
            verifier_id: verifier.id.clone(),
            owner_id: project.developer_id.clone(),
            status: CreditStatus::Issued,
            vintage_year: project.vintage_year,
        };

        self.append(
            EventType::CreditIssued,
            json!({
                "serial_number": credit.serial_number,
                "project_id": credit.project_id,
                "verifier_id": credit.verifier_id,
                "owner_id": credit.owner_id,
            }),
            &verifier.id,
        );

        self.credits.push(credit.clone());
        Ok(credit)
    }

    pub fn transfer_credit(&mut self, serial_number: &str, from_id: &str, to: &User) -> Result<(), String> {
        let credit = self
            .credits
            .iter_mut()
            .find(|c| c.serial_number == serial_number)
            .ok_or_else(|| format!("no credit with serial {}", serial_number))?;

        if credit.owner_id != from_id {
            return Err(format!("{} does not own credit {}", from_id, serial_number));
        }
        if credit.status == CreditStatus::Retired {
            return Err(format!("credit {} is retired and cannot be transferred", serial_number));
        }

        let old_owner = credit.owner_id.clone();
        credit.owner_id = to.id.clone();
        credit.status = CreditStatus::Held;

        self.append(
            EventType::CreditTransferred,
            json!({"serial_number": serial_number, "from": old_owner, "to": to.id}),
            &to.id,
        );
        Ok(())
    }

    /// Retirement is permanent: once retired, `can_retire_credit` will
    /// reject any further retirement attempt on the same serial number,
    /// which is the structural guarantee against double-counting.
    pub fn retire_credit(&mut self, buyer: &User, serial_number: &str) -> Result<(), String> {
        let credit = self
            .credits
            .iter_mut()
            .find(|c| c.serial_number == serial_number)
            .ok_or_else(|| format!("no credit with serial {}", serial_number))?;

        can_retire_credit(buyer, credit)?;

        credit.status = CreditStatus::Retired;

        self.append(
            EventType::CreditRetired,
            json!({"serial_number": serial_number, "retired_by": buyer.id}),
            &buyer.id,
        );
        Ok(())
    }

    pub fn verify_integrity(&self) -> Result<(), crate::ledger::ChainError> {
        crate::ledger::verify_chain(&self.ledger)
    }
}
