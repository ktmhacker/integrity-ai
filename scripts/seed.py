"""Seed the database with stub registry data.

    python -m scripts.seed [--reset]

**This data is fabricated.** MCA21, India's company registry, publishes no free
API, so these 15 companies, their CINs and their directors are invented to
exercise the risk engine. Every CIN follows the real MCA format but belongs to
no real entity, and every director is fictional. Swapping this module for an
MCA21 client is the only change needed to run against live data.

The dataset is arranged to make the fraud heuristics fire:

* three companies share one nominee director (shell-network pattern)
* one is debarred, one is struck off, one is dormant
* one was incorporated weeks ago with INR 10,000 of paid-up capital
* several are unremarkable, so "clear" is a visible outcome too
"""

from __future__ import annotations

import argparse
import datetime as dt
import os
import secrets
import sys

from sqlalchemy import delete
from sqlalchemy.orm import Session

from app.config import get_settings
from app.crypto import fingerprint
from app.database import Base, SessionLocal, engine, init_db
from app.models import AuditLog, Company, CompanyStatus, Director, Role, User
from app.security import hash_password
from app.validation import normalise_name

TODAY = dt.date.today()


def d(days_ago: int) -> dt.date:
    return TODAY - dt.timedelta(days=days_ago)


def align_cin_year(cin: str, incorporated: dt.date) -> str:
    """Rewrite the year segment of a CIN to match the incorporation date.

    A real CIN encodes the year of incorporation at positions 8-11
    (U-45309-DL-**2024**-PTC-441002). Because the ages below are expressed
    relative to today - so that "incorporated 40 days ago" keeps firing the
    young-company rule whenever the seed is run - the literal years in the CINs
    would otherwise drift out of step with the dates. Deriving the segment keeps
    every record internally consistent.
    """
    return cin[:8] + f"{incorporated.year:04d}" + cin[12:]


# --------------------------------------------------------------------------
# People. Reused deliberately - a DIN appearing across companies is the signal.
# --------------------------------------------------------------------------
NOMINEE = {
    "full_name": "Ramesh Kulkarni",
    "din": "00123456",
    "residential_address": "Flat 4B, Shanti Residency, Andheri East, Mumbai 400069",
    "pan_last4": "7391",
}

PEOPLE = {
    "nominee": NOMINEE,
    "meera": {
        "full_name": "Meera Subramanian",
        "din": "01998877",
        "residential_address": "12 Lake View Road, T. Nagar, Chennai 600017",
        "pan_last4": "4412",
    },
    "arjun": {
        "full_name": "Arjun Rathore",
        "din": "02445566",
        "residential_address": "House 88, Sector 44, Gurugram 122003",
        "pan_last4": "8820",
    },
    "farida": {
        "full_name": "Farida Qureshi",
        "din": "03771122",
        "residential_address": "9 Nizam Colony, Banjara Hills, Hyderabad 500034",
        "pan_last4": "1156",
    },
    "obrien": {
        "full_name": "Declan O'Brien",
        "din": "05010101",
        "residential_address": "22 Residency Road, Bengaluru 560025",
        "pan_last4": "6674",
    },
    "sunita": {
        "full_name": "Sunita Deshpande",
        "din": "06334455",
        "residential_address": "301 Kalpataru Heights, Pune 411001",
        "pan_last4": "9903",
    },
    "vikram": {
        "full_name": "Vikram Nair",
        "din": "07889900",
        "residential_address": "7 Marine Drive, Kochi 682031",
        "pan_last4": "2245",
    },
    "anitha": {
        "full_name": "Anitha Prasad",
        "din": "08221133",
        "residential_address": "45 Jubilee Enclave, Visakhapatnam 530003",
        "pan_last4": "5518",
    },
    "harpreet": {
        "full_name": "Harpreet Singh Bedi",
        "din": "09556677",
        "residential_address": "18 Model Town, Ludhiana 141002",
        "pan_last4": "3067",
    },
}


# (key, appointed_days_ago, disqualified)
COMPANIES: list[dict] = [
    {
        "cin": "U45200MH2011PTC223451",
        "name": "Vortex Infratech Private Limited",
        "status": CompanyStatus.ACTIVE,
        "incorporation_date": d(4900),
        "registered_state": "Maharashtra",
        "registered_address": "5th Floor, Onyx Tower, Bandra Kurla Complex, Mumbai 400051",
        "authorised_capital": 50_000_000,
        "paid_up_capital": 42_500_000,
        "last_filing_date": d(120),
        "directors": [("meera", 3900, False), ("arjun", 2100, False)],
    },
    {
        "cin": "U45309DL2024PTC441002",
        "name": "Vortex Buildcon Solutions Private Limited",
        "status": CompanyStatus.ACTIVE,
        "incorporation_date": d(95),
        "registered_state": "Delhi",
        "registered_address": "Shop 3, Gali No. 7, Karol Bagh, New Delhi 110005",
        "authorised_capital": 100_000,
        "paid_up_capital": 10_000,
        "last_filing_date": None,
        "directors": [("nominee", 90, False)],
    },
    {
        "cin": "U70102UP2023PTC178990",
        "name": "Meridian Civil Works Private Limited",
        "status": CompanyStatus.ACTIVE,
        "incorporation_date": d(430),
        "registered_state": "Uttar Pradesh",
        "registered_address": "Plot 21, Industrial Area, Noida 201301",
        "authorised_capital": 500_000,
        "paid_up_capital": 50_000,
        "last_filing_date": d(600),
        "directors": [("nominee", 420, False), ("farida", 400, False)],
    },
    {
        "cin": "U74999HR2022PTC099881",
        "name": "Sablewood Trading Private Limited",
        "status": CompanyStatus.DORMANT,
        "incorporation_date": d(1100),
        "registered_state": "Haryana",
        "registered_address": "Unit 9, Sohna Road, Gurugram 122018",
        "authorised_capital": 200_000,
        "paid_up_capital": 25_000,
        "last_filing_date": d(700),
        "directors": [("nominee", 1090, False)],
    },
    {
        "cin": "U45400KA2009PLC051204",
        "name": "Deccan Highways and Bridges Limited",
        "status": CompanyStatus.ACTIVE,
        "incorporation_date": d(6100),
        "registered_state": "Karnataka",
        "registered_address": "14 Residency Road, Bengaluru 560025",
        "authorised_capital": 250_000_000,
        "paid_up_capital": 180_000_000,
        "last_filing_date": d(85),
        "directors": [("obrien", 5000, False), ("sunita", 3200, False), ("vikram", 900, False)],
    },
    {
        "cin": "U45201TN2015PTC101445",
        "name": "Coromandel Marine Constructions Private Limited",
        "status": CompanyStatus.ACTIVE,
        "incorporation_date": d(3600),
        "registered_state": "Tamil Nadu",
        "registered_address": "3 Harbour Road, Chennai 600001",
        "authorised_capital": 30_000_000,
        "paid_up_capital": 21_000_000,
        "last_filing_date": d(150),
        "directors": [("meera", 3500, False), ("anitha", 1200, False)],
    },
    {
        "cin": "U72900TG2018PTC124556",
        "name": "Nucleus Digital Governance Private Limited",
        "status": CompanyStatus.ACTIVE,
        "incorporation_date": d(2600),
        "registered_state": "Telangana",
        "registered_address": "Cyber Gateway, HITEC City, Hyderabad 500081",
        "authorised_capital": 15_000_000,
        "paid_up_capital": 12_000_000,
        "last_filing_date": d(200),
        "directors": [("farida", 2500, False), ("arjun", 1400, False)],
    },
    {
        "cin": "U45203GJ2013PTC077223",
        "name": "Saurashtra Pipeline Systems Private Limited",
        "status": CompanyStatus.ACTIVE,
        "incorporation_date": d(4300),
        "registered_state": "Gujarat",
        "registered_address": "Plot 112, GIDC Estate, Rajkot 360003",
        "authorised_capital": 20_000_000,
        "paid_up_capital": 16_500_000,
        "last_filing_date": d(240),
        "directors": [("harpreet", 4200, False)],
    },
    {
        "cin": "U45500RJ2016PTC055901",
        "name": "Aravalli Stoneworks Private Limited",
        "status": CompanyStatus.STRUCK_OFF,
        "incorporation_date": d(3200),
        "registered_state": "Rajasthan",
        "registered_address": "Near Kila Gate, Alwar 301001",
        "authorised_capital": 1_000_000,
        "paid_up_capital": 800_000,
        "last_filing_date": d(1500),
        "directors": [("vikram", 3100, True)],
    },
    {
        "cin": "U45202WB2012PTC188334",
        "name": "Hooghly Dredging and Marine Private Limited",
        "status": CompanyStatus.UNDER_LIQUIDATION,
        "incorporation_date": d(4600),
        "registered_state": "West Bengal",
        "registered_address": "8 Strand Road, Kolkata 700001",
        "authorised_capital": 40_000_000,
        "paid_up_capital": 35_000_000,
        "last_filing_date": d(900),
        "directors": [("sunita", 4500, False), ("anitha", 2000, True)],
    },
    {
        "cin": "U74999MH2020PTC340118",
        "name": "Ironclad Facility Management Private Limited",
        "status": CompanyStatus.ACTIVE,
        "incorporation_date": d(1900),
        "registered_state": "Maharashtra",
        "registered_address": "Level 2, Trade Centre, Pune 411014",
        "authorised_capital": 5_000_000,
        "paid_up_capital": 4_200_000,
        "last_filing_date": d(180),
        "directors": [("sunita", 1850, False)],
        "is_blacklisted": True,
        "blacklist_reason": (
            "Debarred for three years from 2025-02-11 for submitting forged "
            "experience certificates on tender NHAI/2024/117."
        ),
    },
    {
        "cin": "U45209KL2017PTC066110",
        "name": "Malabar Coastal Engineering Private Limited",
        "status": CompanyStatus.ACTIVE,
        "incorporation_date": d(2900),
        "registered_state": "Kerala",
        "registered_address": "22 Willingdon Island, Kochi 682003",
        "authorised_capital": 12_000_000,
        "paid_up_capital": 9_000_000,
        "last_filing_date": d(160),
        "directors": [("vikram", 2800, False), ("obrien", 1000, False)],
    },
    {
        "cin": "U45400PB2021PTC052447",
        "name": "O'Brien Constructions Private Limited",
        "status": CompanyStatus.ACTIVE,
        "incorporation_date": d(1500),
        "registered_state": "Punjab",
        "registered_address": "SCO 44, Sector 17, Chandigarh 160017",
        "authorised_capital": 8_000_000,
        "paid_up_capital": 6_400_000,
        "last_filing_date": d(210),
        "directors": [("obrien", 1450, False), ("harpreet", 700, False)],
    },
    {
        "cin": "U27100OR2014PTC091772",
        "name": "Kalinga Steel Fabricators Private Limited",
        "status": CompanyStatus.ACTIVE,
        "incorporation_date": d(3900),
        "registered_state": "Odisha",
        "registered_address": "Industrial Estate, Rourkela 769004",
        "authorised_capital": 18_000_000,
        "paid_up_capital": 14_000_000,
        "last_filing_date": d(300),
        "directors": [("anitha", 3800, False), ("meera", 1100, False)],
    },
    {
        "cin": "U45208AS2025PTC019004",
        "name": "Brahmaputra Riverworks Private Limited",
        "status": CompanyStatus.ACTIVE,
        "incorporation_date": d(40),
        "registered_state": "Assam",
        "registered_address": "House 3, GS Road, Guwahati 781005",
        "authorised_capital": 100_000,
        "paid_up_capital": 15_000,
        "last_filing_date": None,
        "directors": [("nominee", 35, False), ("harpreet", 30, False)],
    },
]


# --------------------------------------------------------------------------
# Users
# --------------------------------------------------------------------------
DEMO_USERS = [
    ("officer.rao", "Priya Rao", Role.OFFICER, "DEMO_OFFICER_PASSWORD"),
    ("analyst.iyer", "Karthik Iyer", Role.ANALYST, "DEMO_ANALYST_PASSWORD"),
    ("auditor.das", "Nabanita Das", Role.AUDITOR, "DEMO_AUDITOR_PASSWORD"),
]

# Used only when the corresponding env var is unset AND we are not in
# production. Documented in the README so the demo is reproducible.
FALLBACK_PASSWORD = "ChangeMe-Demo-2026!"


def resolve_password(env_var: str, production: bool) -> str:
    value = os.environ.get(env_var)
    if value:
        return value
    if production:
        # Never ship a known password to a public deployment.
        generated = secrets.token_urlsafe(18)
        print(f"  ! {env_var} unset - generated: {generated}", file=sys.stderr)
        return generated
    return FALLBACK_PASSWORD


def seed_users(db: Session, production: bool) -> None:
    for username, full_name, role, env_var in DEMO_USERS:
        if db.query(User).filter_by(username=username).first():
            print(f"  = user {username} already exists")
            continue
        db.add(
            User(
                username=username,
                full_name=full_name,
                role=role,
                password_hash=hash_password(resolve_password(env_var, production)),
            )
        )
        print(f"  + user {username} ({role.value})")
    db.commit()


def seed_companies(db: Session) -> None:
    for spec in COMPANIES:
        cin = align_cin_year(spec["cin"], spec["incorporation_date"])
        if db.query(Company).filter_by(cin=cin).first():
            print(f"  = {cin} already present")
            continue
        company = Company(
            cin=cin,
            name=spec["name"],
            name_normalised=normalise_name(spec["name"]),
            status=spec["status"],
            incorporation_date=spec["incorporation_date"],
            registered_state=spec["registered_state"],
            registered_address=spec["registered_address"],
            authorised_capital=spec["authorised_capital"],
            paid_up_capital=spec["paid_up_capital"],
            last_filing_date=spec["last_filing_date"],
            is_blacklisted=spec.get("is_blacklisted", False),
            blacklist_reason=spec.get("blacklist_reason"),
        )
        for person_key, appointed_days, disqualified in spec["directors"]:
            person = PEOPLE[person_key]
            company.directors.append(
                Director(
                    full_name=person["full_name"],
                    din=person["din"],
                    residential_address=person["residential_address"],
                    pan_last4=person["pan_last4"],
                    # Computed from the plaintext DIN once, here; the plaintext
                    # itself is encrypted on the way into the column.
                    din_fingerprint=fingerprint(person["din"]),
                    appointed_on=d(appointed_days),
                    is_disqualified=disqualified,
                )
            )
        db.add(company)
        print(f"  + {cin}  {spec['name']}")
    db.commit()


def reset(db: Session) -> None:
    print("  ! dropping existing rows")
    db.execute(delete(Director))
    db.execute(delete(Company))
    db.execute(delete(AuditLog))
    db.execute(delete(User))
    db.commit()


def main() -> None:
    parser = argparse.ArgumentParser(description="Seed the Integrity AI database.")
    parser.add_argument(
        "--reset", action="store_true", help="delete existing rows before seeding"
    )
    args = parser.parse_args()

    settings = get_settings()
    print(f"Seeding {settings.database_url.split('@')[-1]}")

    Base.metadata.create_all(bind=engine)
    init_db()

    with SessionLocal() as db:
        if args.reset:
            reset(db)
        seed_users(db, settings.is_production)
        seed_companies(db)

    print("\nDone.")
    if not settings.is_production:
        print(f"Demo login: officer.rao / {FALLBACK_PASSWORD}")
        print("(unless DEMO_*_PASSWORD env vars were set)")


if __name__ == "__main__":
    main()
