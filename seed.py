#!/usr/bin/env python3
"""Seed script for CyberSentinel — generates all simulated data."""
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from backend.database import init_db, SessionLocal
from backend.main import seed_data


def main():
    print("🛡️  CyberSentinel — Seeding Database")
    print("=" * 50)
    init_db()
    db = SessionLocal()
    try:
        result = seed_data(db)
        print(f"✅ Events:    {result['total_events']}")
        print(f"✅ Alerts:    {result['total_alerts']}")
        print(f"✅ Incidents: {result['total_incidents']}")
        print(f"📊 {result['alert_reduction']}")
        print("=" * 50)
        print("✅ Database seeded successfully!")
        print("   Run: python -m backend.main")
    finally:
        db.close()


if __name__ == "__main__":
    main()
