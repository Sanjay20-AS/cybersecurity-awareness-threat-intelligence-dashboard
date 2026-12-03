#!/usr/bin/env python3
"""
Load synthetic data into the database for dashboard demonstration.
This runs the ingestion pipeline to populate the database with Phase 0-2 data.
"""

import sys
import os

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from database.connection import get_connection
from database.schema import initialize_database
from database.persistence import PersistenceManager


def main():
    """Load synthetic data into database."""
    print("=" * 70)
    print("SYNTHETIC DATA LOADER")
    print("=" * 70)
    
    try:
        # Initialize database
        print("\n1. Initializing database schema...")
        conn = get_connection()
        initialize_database(conn)
        print("   ✅ Database schema initialized")
        
        # Run ingestion and persistence pipeline
        print("\n2. Running ingestion and persistence pipeline...")
        manager = PersistenceManager(conn)
        results = manager.ingest_and_persist_all()
        
        print("\n3. Ingestion & Persistence Results:")
        
        total_inserted = 0
        for dataset, result in results.items():
            inserted = result.get('inserted', 0)
            duplicates = result.get('duplicates_detected', 0)
            total_inserted += inserted
            print(f"   ✅ {dataset.capitalize():20} {inserted:3d} inserted, {duplicates:2d} duplicates")
        
        # Get summary
        print("\n4. Database Summary:")
        summary = manager.get_summary()
        for entity, count in summary.items():
            print(f"   📊 {entity.capitalize():20} {count:3d} records")
        
        print("\n" + "=" * 70)
        print("✅ DATA LOAD COMPLETE")
        print("=" * 70)
        print("\nThe dashboard now has synthetic data to display.")
        print("Run: streamlit run app.py")
        print("Then navigate to Executive Overview to see metrics and data.\n")
        
        return 0
        
    except Exception as e:
        print(f"\n❌ ERROR: {e}")
        import traceback
        traceback.print_exc()
        return 1


if __name__ == "__main__":
    sys.exit(main())
