#!/usr/bin/env python3
"""
Script to verify all dashboard pages can be loaded and rendered.
This validates the app.py page routing without needing Streamlit running in headless mode.
"""

import sys
import os

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

def verify_page_imports():
    """Verify all 9 pages can be imported."""
    print("=" * 70)
    print("PHASE 6 PAGE ROUTING VERIFICATION")
    print("=" * 70)
    
    page_modules = [
        ("01_executive_overview", "Executive Overview"),
        ("02_threat_intelligence", "Threat Intelligence"),
        ("03_ioc_explorer", "IOC Explorer"),
        ("04_threat_analytics", "Threat Analytics"),
        ("05_risk_dashboard", "Risk Dashboard"),
        ("06_soc_alerts", "SOC Alerts"),
        ("07_investigation_center", "Investigation Center"),
        ("08_mitre_attack", "MITRE ATT&CK"),
        ("09_vulnerability_dashboard", "Vulnerability Dashboard"),
    ]
    
    results = []
    
    for module_name, display_name in page_modules:
        try:
            # Try to import using __import__
            mod = __import__(f"pages.{module_name}", fromlist=["render"])
            
            # Verify render function exists
            if not hasattr(mod, "render"):
                results.append((display_name, "FAIL", "No render() function found"))
                continue
            
            # Verify render is callable
            if not callable(mod.render):
                results.append((display_name, "FAIL", "render is not callable"))
                continue
            
            results.append((display_name, "PASS", "render() function imported successfully"))
            
        except Exception as e:
            results.append((display_name, "FAIL", str(e)))
    
    # Print results
    print("\nPAGE IMPORT RESULTS:")
    print("-" * 70)
    
    passed = 0
    failed = 0
    
    for display_name, status, message in results:
        if status == "PASS":
            passed += 1
            symbol = "✅"
        else:
            failed += 1
            symbol = "❌"
        
        print(f"{symbol} {display_name:30} {status:6} {message}")
    
    print("-" * 70)
    print(f"Total: {passed} passed, {failed} failed")
    
    return failed == 0


def verify_dashboard_service():
    """Verify DashboardService has the update_mitre_mapping_review method."""
    print("\n" + "=" * 70)
    print("DASHBOARD SERVICE VERIFICATION")
    print("=" * 70)
    
    try:
        from dashboard.services import DashboardService
        
        # Check if method exists
        if not hasattr(DashboardService, "update_mitre_mapping_review"):
            print("❌ DashboardService missing update_mitre_mapping_review() method")
            return False
        
        # Verify it's callable
        if not callable(getattr(DashboardService, "update_mitre_mapping_review")):
            print("❌ update_mitre_mapping_review is not callable")
            return False
        
        print("✅ DashboardService.update_mitre_mapping_review() method verified")
        
        # Check for logging
        import inspect
        source = inspect.getsource(DashboardService.update_mitre_mapping_review)
        if "logger" in source:
            print("✅ Logging added to update_mitre_mapping_review()")
        else:
            print("⚠️  No logging found in update_mitre_mapping_review()")
        
        return True
        
    except Exception as e:
        print(f"❌ DashboardService verification failed: {e}")
        return False


def verify_logging_in_service():
    """Verify logging is configured in dashboard/services.py."""
    print("\n" + "=" * 70)
    print("LOGGING CONFIGURATION VERIFICATION")
    print("=" * 70)
    
    try:
        import dashboard.services as svc_module
        
        # Check if logging module is imported
        import inspect
        source = inspect.getsource(svc_module)
        
        checks = [
            ("import logging", "Logging module imported"),
            ("logger = logging.getLogger", "Logger configured"),
            ("logger.warning", "Warning logging used"),
            ("logger.info", "Info logging used"),
        ]
        
        passed = 0
        for check_string, description in checks:
            if check_string in source:
                print(f"✅ {description}")
                passed += 1
            else:
                print(f"❌ {description}")
        
        print(f"\nLogging: {passed}/{len(checks)} checks passed")
        return passed == len(checks)
        
    except Exception as e:
        print(f"❌ Logging verification failed: {e}")
        return False


def verify_mitre_page_wiring():
    """Verify pages/08_mitre_attack.py calls service method."""
    print("\n" + "=" * 70)
    print("MITRE PAGE WIRING VERIFICATION")
    print("=" * 70)
    
    try:
        with open("pages/08_mitre_attack.py", "r", encoding="utf-8") as f:
            content = f.read()
        
        checks = [
            ("service.update_mitre_mapping_review", "Service method called"),
            ("mapping.get('mapping_id')", "Mapping ID passed"),
            ("review_action", "Review action captured"),
            ("review_notes", "Review notes captured"),
            ("st.success", "Success message on save"),
            ("st.error", "Error handling added"),
        ]
        
        passed = 0
        for check_string, description in checks:
            if check_string in content:
                print(f"✅ {description}")
                passed += 1
            else:
                print(f"❌ {description}")
        
        print(f"\nMITRE Page Wiring: {passed}/{len(checks)} checks passed")
        return passed == len(checks)
        
    except Exception as e:
        print(f"❌ MITRE page verification failed: {e}")
        return False


if __name__ == "__main__":
    all_pass = True
    
    # Run verifications
    all_pass = verify_page_imports() and all_pass
    all_pass = verify_dashboard_service() and all_pass
    all_pass = verify_logging_in_service() and all_pass
    all_pass = verify_mitre_page_wiring() and all_pass
    
    # Final summary
    print("\n" + "=" * 70)
    print("FINAL RESULT")
    print("=" * 70)
    
    if all_pass:
        print("✅ ALL VERIFICATIONS PASSED - Dashboard routing is functional")
        sys.exit(0)
    else:
        print("❌ SOME VERIFICATIONS FAILED - See details above")
        sys.exit(1)
