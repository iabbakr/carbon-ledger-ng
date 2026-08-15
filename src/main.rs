mod anomaly;
mod ledger;
mod models;
mod registry;

use models::{Project, ProjectStatus, Role, User};
use registry::Registry;

fn section(title: &str) {
    println!("\n=== {} ===", title);
}

fn main() {
    println!("CarbonLedger NG - tamper-evident carbon credit registry (demo)");

    let mut reg = Registry::new();

    // --- Actors ---
    let developer = User::new("Amina (Project Developer)", Role::Developer);
    let verifier = User::new("Chidi (Independent Verifier)", Role::Verifier);
    let buyer = User::new("Bola (Corporate Buyer)", Role::Buyer);

    // --- Register a project ---
    section("1. Register a project");
    let project = Project {
        id: "proj-jigawa-affor-01".to_string(),
        developer_id: developer.id.clone(),
        name: "Jigawa Community Afforestation".to_string(),
        location: "Jigawa State, Nigeria".to_string(),
        methodology: "Afforestation/Reforestation".to_string(),
        vintage_year: 2026,
        geo_coordinates: (12.2280, 9.5616),
        status: ProjectStatus::PendingVerification,
    };
    reg.register_project(&developer, project.clone())
        .expect("project registration should succeed");
    println!("Registered project '{}' by {}", project.name, developer.name);

    // --- A second, unrelated project (used later for geo-overlap demo) ---
    let project2 = Project {
        id: "proj-kano-solar-01".to_string(),
        developer_id: developer.id.clone(),
        name: "Kano Solar Mini-grid".to_string(),
        location: "Kano State, Nigeria".to_string(),
        methodology: "Solar Mini-grid".to_string(),
        vintage_year: 2026,
        geo_coordinates: (12.0000, 8.5167),
        status: ProjectStatus::PendingVerification,
    };
    reg.register_project(&developer, project2)
        .expect("project registration should succeed");

    // --- Issue a credit ---
    section("2. Verifier approves and issues a credit");
    let credit = reg
        .issue_credit(&verifier, &project.id)
        .expect("issuance by an independent verifier should succeed");
    println!(
        "Issued credit {} for project '{}', owned by {}",
        credit.serial_number, project.name, developer.name
    );

    // --- Fraud control: developer cannot self-verify ---
    section("3. Attempt self-verification (should be rejected)");
    let fake_verifier = User {
        id: developer.id.clone(),
        name: developer.name.clone(),
        role: Role::Verifier, // pretend they also hold a verifier role
    };
    match reg.issue_credit(&fake_verifier, &project.id) {
        Ok(_) => println!("UNEXPECTED: self-verification was allowed!"),
        Err(e) => println!("Correctly rejected: {}", e),
    }

    // --- Transfer to the buyer ---
    section("4. Transfer credit to a buyer");
    reg.transfer_credit(&credit.serial_number, &developer.id, &buyer)
        .expect("transfer should succeed");
    println!("Transferred {} to {}", credit.serial_number, buyer.name);

    // --- Retire the credit ---
    section("5. Buyer retires the credit");
    reg.retire_credit(&buyer, &credit.serial_number)
        .expect("retirement should succeed");
    println!("Retired {} - it has now been permanently used", credit.serial_number);

    // --- Double-counting prevention ---
    section("6. Attempt to retire the same credit again (double-counting)");
    match reg.retire_credit(&buyer, &credit.serial_number) {
        Ok(_) => println!("UNEXPECTED: double retirement was allowed!"),
        Err(e) => println!("Correctly rejected: {}", e),
    }

    // --- Geo-overlap anomaly demo ---
    section("7. Register a project overlapping an existing one (anomaly flag)");
    let suspicious_project = Project {
        id: "proj-jigawa-affor-02".to_string(),
        developer_id: developer.id.clone(),
        name: "Jigawa Reforestation Phase 2".to_string(),
        location: "Jigawa State, Nigeria".to_string(),
        methodology: "Afforestation/Reforestation".to_string(),
        vintage_year: 2026,
        geo_coordinates: (12.2285, 9.5620), // ~60m from project 1
        status: ProjectStatus::PendingVerification,
    };
    reg.register_project(&developer, suspicious_project)
        .expect("registration succeeds even when flagged - a human reviews flags");
    if reg.flags.is_empty() {
        println!("No anomalies flagged.");
    } else {
        for f in &reg.flags {
            println!("FLAGGED [{}]: {}", f.rule, f.detail);
        }
    }

    // --- Ledger integrity check ---
    section("8. Verify the full ledger chain is untampered");
    match reg.verify_integrity() {
        Ok(()) => println!("Ledger integrity OK - {} entries, unbroken chain.", reg.ledger.len()),
        Err(e) => println!("Ledger integrity FAILED: {}", e),
    }

    // --- Tamper demo ---
    section("9. Simulate an attacker editing a past ledger entry directly");
    let mut tampered_ledger = reg.ledger.clone();
    if let Some(entry) = tampered_ledger.get_mut(2) {
        println!("Attacker changes entry {}'s owner_id field without recomputing its hash...", entry.index);
        entry.data["owner_id"] = serde_json::json!("attacker-controlled-id");
    }
    match ledger::verify_chain(&tampered_ledger) {
        Ok(()) => println!("UNEXPECTED: tampering went undetected!"),
        Err(e) => println!("Tampering detected: {}", e),
    }

    println!("\nDemo complete. Run `cargo test` to see the ledger's unit tests.");
}
