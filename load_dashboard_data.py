"""
Load synthetic dashboard data (alerts, investigations, risk assessments).

This script populates the dashboard entities that show on the Executive Overview page.
"""

import json
from datetime import datetime, timedelta
from database.connection import get_connection
from schemas.enums import SeverityLevel, AlertStatus, IncidentStatus
import uuid


def generate_synthetic_alerts():
    """Generate synthetic alert records."""
    conn = get_connection()
    
    alerts_data = [
        {
            "alert_title": "Suspicious Login Attempt",
            "description": "Multiple failed login attempts from non-approved IP",
            "severity": SeverityLevel.HIGH.value,
            "alert_status": AlertStatus.NEW.value,
            "related_observation_ids": json.dumps([]),
            "related_indicator_ids": json.dumps([]),
            "detection_time": (datetime.utcnow() - timedelta(hours=2)).isoformat(),
            "source": "SIEM",
            "assignee": "alice@company.com",
        },
        {
            "alert_title": "Malware Signature Detected",
            "description": "Known malware signature detected in network traffic",
            "severity": SeverityLevel.CRITICAL.value,
            "alert_status": AlertStatus.ACKNOWLEDGED.value,
            "related_observation_ids": json.dumps([]),
            "related_indicator_ids": json.dumps([]),
            "detection_time": (datetime.utcnow() - timedelta(hours=4)).isoformat(),
            "source": "Antivirus",
            "assignee": "bob@company.com",
        },
        {
            "alert_title": "Data Exfiltration Detected",
            "description": "Large data transfer to external IP detected",
            "severity": SeverityLevel.CRITICAL.value,
            "alert_status": AlertStatus.INVESTIGATING.value,
            "related_observation_ids": json.dumps([]),
            "related_indicator_ids": json.dumps([]),
            "detection_time": (datetime.utcnow() - timedelta(hours=6)).isoformat(),
            "source": "Network DLP",
            "assignee": "alice@company.com",
        },
        {
            "alert_title": "Unauthorized API Access",
            "description": "API key used outside normal business hours",
            "severity": SeverityLevel.MEDIUM.value,
            "alert_status": AlertStatus.RESOLVED.value,
            "related_observation_ids": json.dumps([]),
            "related_indicator_ids": json.dumps([]),
            "detection_time": (datetime.utcnow() - timedelta(hours=12)).isoformat(),
            "source": "Application Logs",
            "assignee": "charlie@company.com",
        },
        {
            "alert_title": "Privilege Escalation Attempt",
            "description": "User attempted to escalate privileges",
            "severity": SeverityLevel.HIGH.value,
            "alert_status": AlertStatus.NEW.value,
            "related_observation_ids": json.dumps([]),
            "related_indicator_ids": json.dumps([]),
            "detection_time": (datetime.utcnow() - timedelta(minutes=30)).isoformat(),
            "source": "Windows Event Logs",
            "assignee": "dave@company.com",
        },
    ]
    
    sql = """
    INSERT OR IGNORE INTO alerts
    (id, alert_title, description, severity, alert_status,
     related_observation_ids, related_indicator_ids, detection_time,
     source, assignee, provenance, created_at, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """
    
    for alert in alerts_data:
        alert_id = f"alert_{uuid.uuid4().hex[:8]}"
        now = datetime.utcnow().isoformat()
        params = (
            alert_id,
            alert["alert_title"],
            alert["description"],
            alert["severity"],
            alert["alert_status"],
            alert["related_observation_ids"],
            alert["related_indicator_ids"],
            alert["detection_time"],
            alert["source"],
            alert["assignee"],
            json.dumps({"source": "synthetic_data_loader"}),
            now,
            now,
        )
        conn.execute(sql, params)
    
    conn.commit()
    print(f"✓ Loaded {len(alerts_data)} synthetic alerts")


def generate_synthetic_investigations():
    """Generate synthetic investigation records."""
    conn = get_connection()
    
    investigations_data = [
        {
            "incident_title": "Investigation INC-001: Potential Breach",
            "description": "Investigation into potential data breach detected via DLP",
            "investigation_status": IncidentStatus.OPEN.value,
            "severity": SeverityLevel.CRITICAL.value,
            "incident_type": "DATA_BREACH",
            "start_time": (datetime.utcnow() - timedelta(hours=6)).isoformat(),
        },
        {
            "incident_title": "Investigation INC-002: Malware Containment",
            "description": "Malware detected and contained on endpoint",
            "investigation_status": IncidentStatus.INVESTIGATING.value,
            "severity": SeverityLevel.CRITICAL.value,
            "incident_type": "MALWARE",
            "start_time": (datetime.utcnow() - timedelta(hours=4)).isoformat(),
        },
        {
            "incident_title": "Investigation INC-003: Unauthorized Access",
            "description": "Unauthorized access attempt to critical systems",
            "investigation_status": IncidentStatus.CONTAINED.value,
            "severity": SeverityLevel.HIGH.value,
            "incident_type": "UNAUTHORIZED_ACCESS",
            "start_time": (datetime.utcnow() - timedelta(hours=12)).isoformat(),
        },
        {
            "incident_title": "Investigation INC-004: Privilege Escalation",
            "description": "User attempted privilege escalation",
            "investigation_status": IncidentStatus.CLOSED.value,
            "severity": SeverityLevel.MEDIUM.value,
            "incident_type": "PRIVILEGE_ESCALATION",
            "start_time": (datetime.utcnow() - timedelta(days=2)).isoformat(),
        },
    ]
    
    sql = """
    INSERT OR IGNORE INTO investigations
    (investigation_id, incident_id, incident_title, incident_description, 
     status, investigation_status, severity, investigation_start_time,
     created_at, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """
    
    for idx, investigation in enumerate(investigations_data):
        inv_id = f"inv_{uuid.uuid4().hex[:8]}"
        incident_id = f"incident_{uuid.uuid4().hex[:8]}"
        now = datetime.utcnow().isoformat()
        params = (
            inv_id,
            incident_id,
            investigation["incident_title"],
            investigation["description"],
            investigation["investigation_status"],  # for status column
            investigation["investigation_status"],  # for investigation_status column
            investigation["severity"],
            investigation["start_time"],
            now,
            now,
        )
        conn.execute(sql, params)
    
    conn.commit()
    print(f"✓ Loaded {len(investigations_data)} synthetic investigations")


def generate_synthetic_risk_assessments():
    """Generate synthetic risk assessment records."""
    conn = get_connection()
    
    assessments_data = [
        {
            "entity_type": "SYSTEM",
            "entity_id": "sys_001",
            "entity_description": "Critical Database Server",
            "risk_level": "CRITICAL",
            "risk_score": 9.2,
            "severity": SeverityLevel.CRITICAL.value,
        },
        {
            "entity_type": "SYSTEM",
            "entity_id": "sys_002",
            "entity_description": "Web Application Server",
            "risk_level": "HIGH",
            "risk_score": 7.8,
            "severity": SeverityLevel.HIGH.value,
        },
        {
            "entity_type": "USER",
            "entity_id": "user_001",
            "entity_description": "Admin Account",
            "risk_level": "HIGH",
            "risk_score": 7.5,
            "severity": SeverityLevel.HIGH.value,
        },
        {
            "entity_type": "SYSTEM",
            "entity_id": "sys_003",
            "entity_description": "File Server",
            "risk_level": "MEDIUM",
            "risk_score": 5.2,
            "severity": SeverityLevel.MEDIUM.value,
        },
        {
            "entity_type": "USER",
            "entity_id": "user_002",
            "entity_description": "Service Account",
            "risk_level": "MEDIUM",
            "risk_score": 4.8,
            "severity": SeverityLevel.MEDIUM.value,
        },
    ]
    
    sql = """
    INSERT OR IGNORE INTO assessments
    (assessment_id, entity_type, entity_id, entity_description, assessment_type,
     severity, severity_score, risk_score, risk_level, rationale, assessed_at, created_at, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """
    
    for assessment in assessments_data:
        risk_id = f"risk_{uuid.uuid4().hex[:8]}"
        now = datetime.utcnow().isoformat()
        params = (
            risk_id,
            assessment["entity_type"],
            assessment["entity_id"],
            assessment["entity_description"],
            "RISK",  # Changed from RISK_ASSESSMENT to RISK
            assessment["severity"],
            assessment["risk_score"],
            assessment["risk_score"],
            assessment["risk_level"],
            f"Risk assessment for {assessment['entity_description']}",
            now,
            now,
            now,
        )
        conn.execute(sql, params)
    
    conn.commit()
    print(f"✓ Loaded {len(assessments_data)} synthetic risk assessments")


def generate_synthetic_mitre_mappings():
    """Generate synthetic MITRE ATT&CK mappings."""
    conn = get_connection()
    
    # Get investigation IDs from database
    cursor = conn.execute("SELECT investigation_id FROM investigations LIMIT 4")
    investigation_ids = [row["investigation_id"] for row in cursor.fetchall()]
    
    if not investigation_ids:
        print("⚠ No investigations found, skipping MITRE mappings")
        return
    
    mitre_mappings_data = [
        {
            "investigation_id": investigation_ids[0],
            "mitre_technique_id": "T1566",
            "mitre_technique_name": "Phishing",
            "tactic": "Initial Access",
            "evidence_summary": "Multiple phishing emails detected with malicious attachments",
            "mapping_status": "CONFIRMED",
            "confidence_score": 0.95,
        },
        {
            "investigation_id": investigation_ids[0],
            "mitre_technique_id": "T1192",
            "mitre_technique_name": "Spearphishing Link",
            "tactic": "Initial Access",
            "evidence_summary": "Spearphishing links found in email metadata",
            "mapping_status": "ANALYST_REVIEWED",
            "confidence_score": 0.85,
        },
        {
            "investigation_id": investigation_ids[1],
            "mitre_technique_id": "T1486",
            "mitre_technique_name": "Data Encrypted for Impact",
            "tactic": "Impact",
            "evidence_summary": "Files encrypted with unknown extension, ransom note found",
            "mapping_status": "CONFIRMED",
            "confidence_score": 0.98,
        },
        {
            "investigation_id": investigation_ids[1],
            "mitre_technique_id": "T1489",
            "mitre_technique_name": "Service Stop",
            "tactic": "Impact",
            "evidence_summary": "Critical services disabled before encryption began",
            "mapping_status": "ANALYST_REVIEWED",
            "confidence_score": 0.90,
        },
        {
            "investigation_id": investigation_ids[2],
            "mitre_technique_id": "T1110",
            "mitre_technique_name": "Brute Force",
            "tactic": "Credential Access",
            "evidence_summary": "Multiple failed login attempts from single source",
            "mapping_status": "CONFIRMED",
            "confidence_score": 0.92,
        },
        {
            "investigation_id": investigation_ids[2],
            "mitre_technique_id": "T1021",
            "mitre_technique_name": "Remote Services",
            "tactic": "Lateral Movement",
            "evidence_summary": "RDP sessions established after credential compromise",
            "mapping_status": "AUTOMATED_SUGGESTION",
            "confidence_score": 0.78,
        },
        {
            "investigation_id": investigation_ids[3],
            "mitre_technique_id": "T1548",
            "mitre_technique_name": "Abuse Elevation Control Mechanism",
            "tactic": "Privilege Escalation",
            "evidence_summary": "Privilege escalation attempt detected via UAC bypass",
            "mapping_status": "ANALYST_REVIEWED",
            "confidence_score": 0.88,
        },
        {
            "investigation_id": investigation_ids[3],
            "mitre_technique_id": "T1033",
            "mitre_technique_name": "System Owner/User Discovery",
            "tactic": "Discovery",
            "evidence_summary": "Whoami and system discovery commands executed",
            "mapping_status": "CONFIRMED",
            "confidence_score": 0.93,
        },
    ]
    
    sql = """
    INSERT OR IGNORE INTO mitre_mappings
    (mapping_id, investigation_id, mitre_technique_id, mitre_technique_name, 
     tactic, evidence_summary, mapping_status, confidence_score, mapped_at, created_at, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """
    
    for mapping in mitre_mappings_data:
        mapping_id = f"mitre_{uuid.uuid4().hex[:8]}"
        now = datetime.utcnow().isoformat()
        params = (
            mapping_id,
            mapping["investigation_id"],
            mapping["mitre_technique_id"],
            mapping["mitre_technique_name"],
            mapping["tactic"],
            mapping["evidence_summary"],
            mapping["mapping_status"],
            mapping["confidence_score"],
            now,
            now,
            now,
        )
        conn.execute(sql, params)
    
    conn.commit()
    print(f"✓ Loaded {len(mitre_mappings_data)} synthetic MITRE mappings")


def main():
    """Load all synthetic dashboard data."""
    print("Loading synthetic dashboard data...")
    try:
        generate_synthetic_alerts()
        generate_synthetic_investigations()
        generate_synthetic_risk_assessments()
        generate_synthetic_mitre_mappings()
        print("\n✓ Dashboard data loaded successfully!")
    except Exception as e:
        print(f"\n✗ Error loading data: {e}")
        raise


if __name__ == "__main__":
    main()
